#include <stddef.h>
#include <stdint.h>

#ifndef DMR_HOST_TEST
#if defined(__vita__)
#include <psp2/kernel/error.h>
#include <psp2kern/kernel/modulemgr.h>
#include <taihen.h>
extern int module_get_offset(SceUID pid, SceUID modid, int segment,
                             size_t offset, uintptr_t *address);
#else
#include <kernel.h>
#include <taihen.h>
extern int module_get_offset(SceUID pid, SceUID modid, int segment,
                             size_t offset, uintptr_t *address);
#endif
#endif

#ifndef KERNEL_PID
#define KERNEL_PID 0x10005
#endif

typedef char dmr_assert_different_uid_class[
	((uint32_t)SCE_KERNEL_ERROR_DIFFERENT_UID_CLASS == 0x80028002u) ? 1 : -1];

#ifndef TAI_NEXT
#define TAI_NEXT(func, ref, ...) TAI_CONTINUE(int, ref, ##__VA_ARGS__)
#endif

#define BUDGET_ID_CURRENT 0

#include "profile.h"

static tai_hook_ref_t s_hookRef[2];
static SceUID s_hookUid[2] = {-1, -1};
static SceUID s_injectUid[DMR_PATCH_SITE_COUNT] = {-1, -1};

/* Needed due to the way BudgetIDtoBudgetObj() in SceProcessmgr validates MAIN budgets. */
static int sceKernelGrowBudget_patched(SceUID budgetId, int index, SceSize size)
{
	int ret = TAI_NEXT(sceKernelGrowBudget_patched, s_hookRef[0], budgetId, index, size);
	if ((uint32_t)ret == (uint32_t)SCE_KERNEL_ERROR_DIFFERENT_UID_CLASS)
	{
		ret = TAI_NEXT(sceKernelGrowBudget_patched, s_hookRef[0], BUDGET_ID_CURRENT, index, size);
	}

	return ret;
}

/* Can safely always return 1; SceAppMgr only uses this import for budget management. */
static int sceSblACMgrIsWebCoreOrWebKitProcess_patched(SceUID pid)
{
	TAI_NEXT(sceSblACMgrIsWebCoreOrWebKitProcess_patched, s_hookRef[1], pid);
	return 1;
}

static int verify_module_span(SceUID modid, uint32_t offset, size_t size, uintptr_t *address)
{
	uintptr_t start = 0;
	uintptr_t last = 0;
	if (!size || offset > UINT32_MAX - (size - 1u))
		return 0;
	if (module_get_offset(KERNEL_PID, modid, 0, offset, &start) < 0 || !start)
		return 0;
	if (module_get_offset(KERNEL_PID, modid, 0, offset + size - 1u, &last) < 0 ||
	    last < start || (size_t)(last - start) != size - 1u)
		return 0;
	*address = start;
	return 1;
}

static void release_all_patches(void)
{
	for (size_t i = DMR_PATCH_SITE_COUNT; i > 0u; --i) {
		size_t idx = i - 1u;
		if (s_injectUid[idx] >= 0) {
			taiInjectReleaseForKernel(s_injectUid[idx]);
			s_injectUid[idx] = -1;
		}
	}
	for (size_t i = 2u; i > 0u; --i) {
		size_t idx = i - 1u;
		if (s_hookUid[idx] >= 0) {
			taiHookReleaseForKernel(s_hookUid[idx], s_hookRef[idx]);
			s_hookUid[idx] = -1;
		}
	}
}

int module_start(SceSize args, const void *argp)
{
	(void)args;
	(void)argp;

	tai_module_info_t info;
	info.size = sizeof(tai_module_info_t);
	if (taiGetModuleInfoForKernel(KERNEL_PID, "SceAppMgr", &info) < 0)
		return SCE_KERNEL_START_NO_RESIDENT;

	const dmr_profile *profile = dmr_profile_for_nid(info.module_nid);
	const dmr_layout *layout = dmr_layout_for_profile(profile);
	if (!profile || !layout)
		return SCE_KERNEL_START_NO_RESIDENT;

	/* Validate every patch site's pre-patch instruction bytes before publishing any hook or inject. */
	for (size_t i = 0; i < DMR_PATCH_SITE_COUNT; ++i) {
		const dmr_patch_site *site = &layout->sites[i];
		uintptr_t addr = 0;
		if (!verify_module_span(info.modid, site->check_offset, site->check_len, &addr))
			return SCE_KERNEL_START_NO_RESIDENT;
		if (!dmr_bytes_match((const uint8_t *)addr, site->check_bytes, site->check_len))
			return SCE_KERNEL_START_NO_RESIDENT;
	}

	s_hookUid[0] = taiHookFunctionImportForKernel(
		KERNEL_PID, &s_hookRef[0], "SceAppMgr",
		profile->procmgr_lib_nid, profile->grow_budget_nid,
		sceKernelGrowBudget_patched);
	if (s_hookUid[0] < 0) {
		release_all_patches();
		return SCE_KERNEL_START_NO_RESIDENT;
	}

	s_hookUid[1] = taiHookFunctionImportForKernel(
		KERNEL_PID, &s_hookRef[1], "SceAppMgr",
		DMR_AC_LIB_NID, DMR_AC_FUNC_NID,
		sceSblACMgrIsWebCoreOrWebKitProcess_patched);
	if (s_hookUid[1] < 0) {
		release_all_patches();
		return SCE_KERNEL_START_NO_RESIDENT;
	}

	/* Allow apps with any budget type in both sceAppMgrGrowMemory and sceAppMgrGrowMemory3. */
	for (size_t i = 0; i < DMR_PATCH_SITE_COUNT; ++i) {
		const dmr_patch_site *site = &layout->sites[i];
		s_injectUid[i] = taiInjectDataForKernel(
			KERNEL_PID, info.modid, 0,
			site->patch_offset, site->patch_bytes, site->patch_len);
		if (s_injectUid[i] < 0) {
			release_all_patches();
			return SCE_KERNEL_START_NO_RESIDENT;
		}
	}

	return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize args, const void *argp)
{
	(void)args;
	(void)argp;
	release_all_patches();
	return SCE_KERNEL_STOP_SUCCESS;
}

#ifndef DMR_HOST_TEST
#if defined(__vita__)
int _start(SceSize args, const void *argp) __attribute__((weak, alias("module_start")));
#else
int __module_start(SceSize args, const void *argp)
{
	return module_start(args, argp);
}

int __module_stop(SceSize args, const void *argp)
{
	return module_stop(args, argp);
}
#endif
#endif
