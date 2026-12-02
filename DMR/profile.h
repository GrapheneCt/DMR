#ifndef DMR_PROFILE_H
#define DMR_PROFILE_H

#include <stddef.h>
#include <stdint.h>

#define DMR_AC_LIB_NID       0x9AD8E213u /* SceSblACMgrForDriver */
#define DMR_AC_FUNC_NID      0x0139FC20u /* ksceSblACMgrIsWebCoreOrWebKitProcess */

/* SceProcessmgrForKernel library & sceKernelGrowBudget function NIDs changed in 3.63. */
#define DMR_PROCMGR_LIB_360  0x7A69DE86u /* 3.55 - 3.61 */
#define DMR_GROW_BUDGET_360  0x029378ACu
#define DMR_PROCMGR_LIB_363  0xEB1F8EF7u /* 3.63 - 3.74, 4.00 */
#define DMR_GROW_BUDGET_363  0x48DD3348u

#define DMR_PATCH_SITE_COUNT 2u

typedef struct {
	uint32_t check_offset;
	uint8_t check_len;
	uint8_t check_bytes[26];
	uint32_t patch_offset;
	uint8_t patch_len;
	uint8_t patch_bytes[4];
} dmr_patch_site;

typedef struct {
	dmr_patch_site sites[DMR_PATCH_SITE_COUNT]; /* [0]=GrowMemory, [1]=GrowMemory3 */
} dmr_layout;

typedef struct {
	uint32_t appmgr_nid;
	uint32_t procmgr_lib_nid;
	uint32_t grow_budget_nid;
	uint8_t layout_idx;
} dmr_profile;

/* Verified against decrypted SceAppMgr binaries across 3.55-3.74 and 4.00 INAI
 * (retail CEX, DevKit TOOL, TestKit DEX, internal QAF, and 4.00 debug bank).
 * Module and library versions are distinguished strictly by NIDs, never by a
 * spoofable system software version. */
static const dmr_layout g_dmr_layouts[] = {
	/* Layout 0: 3.55 - 3.65, 3.650.000 internal, 4.00 INAI active (release).
	 * At offset-6: ldr.w r3, [r0, #0x138]; mov r4, r0; cbz r3, +0x2e (bb b1)
	 * Patch cbz r3 -> b.n +0x2e (17 e0) to bypass budgetType != 0 -> 0x8080201C. */
	{{
		{0x0F76Eu, 8u, {0xD0, 0xF8, 0x38, 0x31, 0x04, 0x46, 0xBB, 0xB1}, 0x0F774u, 2u, {0x17, 0xE0}},
		{0x0F8C0u, 8u, {0xD0, 0xF8, 0x38, 0x31, 0x04, 0x46, 0xBB, 0xB1}, 0x0F8C6u, 2u, {0x17, 0xE0}},
	}},
	/* Layout 1: 3.67 - 3.68 (CEX / TOOL / DEX). */
	{{
		{0x0F77Au, 8u, {0xD0, 0xF8, 0x38, 0x31, 0x04, 0x46, 0xBB, 0xB1}, 0x0F780u, 2u, {0x17, 0xE0}},
		{0x0F8CCu, 8u, {0xD0, 0xF8, 0x38, 0x31, 0x04, 0x46, 0xBB, 0xB1}, 0x0F8D2u, 2u, {0x17, 0xE0}},
	}},
	/* Layout 2: 3.69 - 3.74 (CEX / TOOL / DEX / internal). */
	{{
		{0x0F7A2u, 8u, {0xD0, 0xF8, 0x38, 0x31, 0x04, 0x46, 0xBB, 0xB1}, 0x0F7A8u, 2u, {0x17, 0xE0}},
		{0x0F8F4u, 8u, {0xD0, 0xF8, 0x38, 0x31, 0x04, 0x46, 0xBB, 0xB1}, 0x0F8FAu, 2u, {0x17, 0xE0}},
	}},
	/* Layout 3: 4.00 INAI os0_inactive debug bank (FW_DEBUG=1).
	 * GrowMemory:  cmp r5, #0; bne.n 0x1D4C0 (7d d1)       -> nop (00 bf)
	 * GrowMemory3: cmp r5, #0; bne.w 0x1D7CC (40 f0 83 80) -> nop; nop (00 bf 00 bf) */
	{{
		{
			0x1D3ACu, 24u,
			{
				0xD0, 0xF8, 0x38, 0x51, 0x4F, 0xF0, 0xFF, 0x33,
				0x04, 0x46, 0x01, 0x21, 0xDB, 0xF8, 0x00, 0x00,
				0xCB, 0xF8, 0x04, 0x30, 0x00, 0x2D, 0x7D, 0xD1
			},
			0x1D3C2u, 2u, {0x00, 0xBF}
		},
		{
			0x1D6AEu, 26u,
			{
				0xD0, 0xF8, 0x38, 0x51, 0x4F, 0xF0, 0xFF, 0x33,
				0x04, 0x46, 0x01, 0x21, 0xDB, 0xF8, 0x00, 0x00,
				0xCB, 0xF8, 0x04, 0x30, 0x00, 0x2D, 0x40, 0xF0,
				0x83, 0x80
			},
			0x1D6C2u, 4u, {0x00, 0xBF, 0x00, 0xBF}
		},
	}},
};

static const dmr_profile g_dmr_profiles[] = {
	{0x94CEFE4Bu, DMR_PROCMGR_LIB_360, DMR_GROW_BUDGET_360, 0u}, /* 3.55 CEX/TOOL/DEX */
	{0xDFBC288Cu, DMR_PROCMGR_LIB_360, DMR_GROW_BUDGET_360, 0u}, /* 3.57 CEX/TOOL/DEX */
	{0xDBB29DB7u, DMR_PROCMGR_LIB_360, DMR_GROW_BUDGET_360, 0u}, /* 3.60 CEX/TOOL/DEX/Internal */
	{0xB5F8EA7Cu, DMR_PROCMGR_LIB_360, DMR_GROW_BUDGET_360, 0u}, /* 3.61 CEX/TOOL/DEX */
	{0x23B967C5u, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 0u}, /* 3.63 CEX/TOOL/DEX/Internal/DEBUGGER */
	{0x437991F2u, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 0u}, /* 3.650.000 Internal & 4.00 INAI active */
	{0x1C9879D6u, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 0u}, /* 3.65 CEX/TOOL/DEX/Internal */
	{0x54E2E984u, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 1u}, /* 3.67 CEX/TOOL/DEX */
	{0xC3C538DEu, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 1u}, /* 3.68 CEX/TOOL/DEX */
	{0x321E4852u, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 2u}, /* 3.69 CEX */
	{0x700DA0CDu, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 2u}, /* 3.70 CEX */
	{0xF7846B4Eu, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 2u}, /* 3.71 CEX/TOOL */
	{0xA8E80BA8u, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 2u}, /* 3.72 CEX/DEX/Internal */
	{0xB299D195u, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 2u}, /* 3.73 CEX/TOOL */
	{0x30007BD3u, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 2u}, /* 3.74 CEX */
	{0x51C8AC87u, DMR_PROCMGR_LIB_363, DMR_GROW_BUDGET_363, 3u}, /* 4.00 INAI debug bank (FW_DEBUG) */
};

static inline const dmr_profile *dmr_profile_for_nid(uint32_t appmgr_nid)
{
	for (size_t i = 0; i < sizeof(g_dmr_profiles) / sizeof(g_dmr_profiles[0]); ++i) {
		if (g_dmr_profiles[i].appmgr_nid == appmgr_nid)
			return &g_dmr_profiles[i];
	}
	return NULL;
}

static inline const dmr_layout *dmr_layout_for_profile(const dmr_profile *profile)
{
	if (!profile || profile->layout_idx >= sizeof(g_dmr_layouts) / sizeof(g_dmr_layouts[0]))
		return NULL;
	return &g_dmr_layouts[profile->layout_idx];
}

static inline int dmr_bytes_match(const uint8_t *actual, const uint8_t *expected, size_t len)
{
	for (size_t i = 0; i < len; ++i) {
		if (actual[i] != expected[i])
			return 0;
	}
	return 1;
}

#endif /* DMR_PROFILE_H */
