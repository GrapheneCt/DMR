#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Host mock definitions for taiHEN / Vita kernel types */
typedef int SceUID;
typedef size_t SceSize;
typedef uintptr_t tai_hook_ref_t;

typedef struct {
	size_t size;
	SceUID modid;
	uint32_t module_nid;
} tai_module_info_t;

#define KERNEL_PID 0x10005
#define SCE_KERNEL_START_SUCCESS 0
#define SCE_KERNEL_START_NO_RESIDENT 1
#define SCE_KERNEL_STOP_SUCCESS 0
#define SCE_KERNEL_ERROR_DIFFERENT_UID_CLASS ((int)0x80028002u)

static int g_mock_grow_budget_ret = 0;
static SceUID g_mock_grow_budget_calls[4];
static int g_mock_grow_budget_call_count = 0;
static int g_mock_acmgr_calls = 0;

static int mock_next_sceKernelGrowBudget_patched(SceUID budgetId, int index, SceSize size)
{
	(void)index;
	(void)size;
	if (g_mock_grow_budget_call_count < 4)
		g_mock_grow_budget_calls[g_mock_grow_budget_call_count] = budgetId;
	g_mock_grow_budget_call_count++;
	if (budgetId != 0 && g_mock_grow_budget_ret == SCE_KERNEL_ERROR_DIFFERENT_UID_CLASS)
		return SCE_KERNEL_ERROR_DIFFERENT_UID_CLASS;
	return 0;
}

static int mock_next_sceSblACMgrIsWebCoreOrWebKitProcess_patched(SceUID pid)
{
	(void)pid;
	g_mock_acmgr_calls++;
	return 0;
}

#define TAI_NEXT(func, ref, ...) mock_next_##func(__VA_ARGS__)

static uint8_t g_fake_seg0[0x20000];
static uint32_t g_mock_mod_nid = 0;
static int g_mock_get_info_ret = 0;
static int g_fail_hook_at = -1;
static int g_fail_inject_at = -1;

static int g_hook_count = 0;
static int g_hook_released = 0;
static uint32_t g_hook_libs[4];
static uint32_t g_hook_funcs[4];

static int g_inject_count = 0;
static int g_inject_released = 0;
static uint32_t g_inject_offsets[4];
static uint8_t g_inject_data[4][4];
static size_t g_inject_sizes[4];

static int taiGetModuleInfoForKernel(SceUID pid, const char *name, tai_module_info_t *info)
{
	assert(pid == KERNEL_PID);
	assert(strcmp(name, "SceAppMgr") == 0);
	assert(info->size == sizeof(tai_module_info_t));
	if (g_mock_get_info_ret < 0)
		return g_mock_get_info_ret;
	info->modid = 0x1234;
	info->module_nid = g_mock_mod_nid;
	return 0;
}

static int module_get_offset(SceUID pid, SceUID modid, int segment, size_t offset, uintptr_t *address)
{
	assert(pid == KERNEL_PID);
	assert(modid == 0x1234);
	assert(segment == 0);
	if (offset >= sizeof(g_fake_seg0))
		return -1;
	*address = (uintptr_t)(g_fake_seg0 + offset);
	return 0;
}

static SceUID taiHookFunctionImportForKernel(
	SceUID pid, tai_hook_ref_t *ref, const char *module,
	uint32_t lib_nid, uint32_t func_nid, const void *hook_func)
{
	(void)hook_func;
	assert(pid == KERNEL_PID);
	assert(strcmp(module, "SceAppMgr") == 0);
	if (g_hook_count == g_fail_hook_at)
		return -1;
	g_hook_libs[g_hook_count] = lib_nid;
	g_hook_funcs[g_hook_count] = func_nid;
	*ref = (g_hook_count == 0) ? 0x1001u : 0x1002u;
	return 100 + g_hook_count++;
}

static int taiHookReleaseForKernel(SceUID uid, tai_hook_ref_t ref)
{
	(void)ref;
	assert(uid >= 100);
	g_hook_released++;
	return 0;
}

static SceUID taiInjectDataForKernel(
	SceUID pid, SceUID modid, int segidx, uint32_t offset, const void *data, size_t size)
{
	assert(pid == KERNEL_PID);
	assert(modid == 0x1234);
	assert(segidx == 0);
	if (g_inject_count == g_fail_inject_at)
		return -1;
	g_inject_offsets[g_inject_count] = offset;
	g_inject_sizes[g_inject_count] = size;
	memcpy(g_inject_data[g_inject_count], data, size);
	return 200 + g_inject_count++;
}

static int taiInjectReleaseForKernel(SceUID uid)
{
	assert(uid >= 200);
	g_inject_released++;
	return 0;
}

#define DMR_HOST_TEST 1
#include "main.c"

static void reset_mocks(void)
{
	memset(g_fake_seg0, 0, sizeof(g_fake_seg0));
	g_mock_get_info_ret = 0;
	g_fail_hook_at = -1;
	g_fail_inject_at = -1;
	g_hook_count = 0;
	g_hook_released = 0;
	g_inject_count = 0;
	g_inject_released = 0;
	g_mock_grow_budget_ret = 0;
	g_mock_grow_budget_call_count = 0;
	g_mock_acmgr_calls = 0;
	s_hookUid[0] = s_hookUid[1] = -1;
	s_injectUid[0] = s_injectUid[1] = -1;
}

static void populate_seg0_for_profile(const dmr_profile *p)
{
	const dmr_layout *l = dmr_layout_for_profile(p);
	assert(l != NULL);
	for (size_t i = 0; i < DMR_PATCH_SITE_COUNT; ++i) {
		memcpy(g_fake_seg0 + l->sites[i].check_offset, l->sites[i].check_bytes, l->sites[i].check_len);
	}
}

int main(void)
{
	/* 1. Verify every known NID profile loads, hooks exact NIDs, injects both sites, and stops cleanly. */
	size_t profile_count = sizeof(g_dmr_profiles) / sizeof(g_dmr_profiles[0]);
	assert(profile_count == 16u);
	for (size_t i = 0; i < profile_count; ++i) {
		const dmr_profile *p = &g_dmr_profiles[i];
		const dmr_layout *l = dmr_layout_for_profile(p);
		reset_mocks();
		g_mock_mod_nid = p->appmgr_nid;
		populate_seg0_for_profile(p);

		assert(module_start(0, NULL) == SCE_KERNEL_START_SUCCESS);
		assert(g_hook_count == 2);
		assert(g_hook_libs[0] == p->procmgr_lib_nid);
		assert(g_hook_funcs[0] == p->grow_budget_nid);
		assert(g_hook_libs[1] == DMR_AC_LIB_NID);
		assert(g_hook_funcs[1] == DMR_AC_FUNC_NID);
		assert(g_inject_count == 2);
		for (size_t s = 0; s < DMR_PATCH_SITE_COUNT; ++s) {
			assert(g_inject_offsets[s] == l->sites[s].patch_offset);
			assert(g_inject_sizes[s] == l->sites[s].patch_len);
			assert(memcmp(g_inject_data[s], l->sites[s].patch_bytes, l->sites[s].patch_len) == 0);
		}

		assert(module_stop(0, NULL) == SCE_KERNEL_STOP_SUCCESS);
		assert(g_hook_released == 2);
		assert(g_inject_released == 2);
	}

	/* 2. Unknown NID is rejected with zero hooks/injections. */
	reset_mocks();
	g_mock_mod_nid = 0xDEADBEEFu;
	assert(module_start(0, NULL) == SCE_KERNEL_START_NO_RESIDENT);
	assert(g_hook_count == 0 && g_inject_count == 0);

	/* 3. Signature mismatch rejects before publishing any hook/injection. */
	reset_mocks();
	g_mock_mod_nid = 0x1C9879D6u;
	populate_seg0_for_profile(dmr_profile_for_nid(0x1C9879D6u));
	g_fake_seg0[0x0F774u] ^= 0xFFu;
	assert(module_start(0, NULL) == SCE_KERNEL_START_NO_RESIDENT);
	assert(g_hook_count == 0 && g_inject_count == 0);

	/* 4. Partial failure on second hook rolls back first hook cleanly. */
	reset_mocks();
	g_mock_mod_nid = 0x1C9879D6u;
	populate_seg0_for_profile(dmr_profile_for_nid(0x1C9879D6u));
	g_fail_hook_at = 1;
	assert(module_start(0, NULL) == SCE_KERNEL_START_NO_RESIDENT);
	assert(g_hook_count == 1 && g_hook_released == 1 && g_inject_count == 0);

	/* 5. Partial failure on second inject rolls back first inject and both hooks cleanly. */
	reset_mocks();
	g_mock_mod_nid = 0x51C8AC87u;
	populate_seg0_for_profile(dmr_profile_for_nid(0x51C8AC87u));
	g_fail_inject_at = 1;
	assert(module_start(0, NULL) == SCE_KERNEL_START_NO_RESIDENT);
	assert(g_hook_count == 2 && g_hook_released == 2);
	assert(g_inject_count == 1 && g_inject_released == 1);

	/* 6. Hook behavior: DIFFERENT_UID_CLASS retries with BUDGET_ID_CURRENT (0), ACMgr forces 1. */
	reset_mocks();
	g_mock_mod_nid = 0x1C9879D6u;
	populate_seg0_for_profile(dmr_profile_for_nid(0x1C9879D6u));
	assert(module_start(0, NULL) == SCE_KERNEL_START_SUCCESS);
	g_mock_grow_budget_ret = SCE_KERNEL_ERROR_DIFFERENT_UID_CLASS;
	assert(sceKernelGrowBudget_patched(0x5555, 0, 32u << 20) == 0);
	assert(g_mock_grow_budget_call_count == 2);
	assert(g_mock_grow_budget_calls[0] == 0x5555);
	assert(g_mock_grow_budget_calls[1] == BUDGET_ID_CURRENT);
	assert(sceSblACMgrIsWebCoreOrWebKitProcess_patched(0) == 1);
	assert(g_mock_acmgr_calls == 1);
	assert(module_stop(0, NULL) == SCE_KERNEL_STOP_SUCCESS);

	printf("ALL DMR HOST TESTS PASSED (%zu profiles verified)\n", profile_count);
	return 0;
}
