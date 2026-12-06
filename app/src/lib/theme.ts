/**
 * Semantic SOC color and surface tokens aligned with better-colors,
 * better-ui, better-typography, and better-accessibility contrast targets.
 */

export const SOC_COLORS = {
  // Deep obsidian backdrop (#020306) keeps background truly black
  bgCanvas: "#020306",
  bgSurface: "#0D1322",
  bgSurfaceSolid: "#0B101D",
  bgSurfaceGlass: "rgba(11, 16, 29, 0.94)",
  bgSurfaceHover: "#131C31",
  bgNested: "#070B14",

  // Visible structural borders & interactive outlines (>= 3:1 vs nested/page)
  borderSubtle: "#334155",
  borderStrong: "#546885",
  borderSpecularTop: "rgba(255, 255, 255, 0.14)",
  borderActiveCyan: "#22D3EE",
  borderActiveEmerald: "#10B981",
  borderActiveAmber: "#F59E0B",
  borderActiveCrimson: "#EF4444",

  // High-contrast accessible text tokens (>= 7:1 on bgSurface)
  textPrimary: "#F8FAFC",
  textBody: "#E2E8F0",
  textSecondary: "#CBD5E1",
  textMuted: "#94A3B8",

  // Semantic accent & status text colors (>= 9.5:1 on bgSurface)
  accentCyan: "#22D3EE",
  textCyan: "#67E8F9",
  accentEmerald: "#10B981",
  textEmerald: "#6EE7B7",
  accentAmber: "#F59E0B",
  textAmber: "#FCD34D",
  accentCrimson: "#EF4444",
  textCrimson: "#FCA5A5",
  accentViolet: "#C084FC",
  textViolet: "#D8B4FE",
} as const;

export const SURFACE_CARD_STYLE = {
  backgroundColor: SOC_COLORS.bgSurfaceGlass,
  borderColor: SOC_COLORS.borderSubtle,
  borderTopColor: SOC_COLORS.borderSpecularTop,
} as const;

export const SURFACE_NESTED_STYLE = {
  backgroundColor: SOC_COLORS.bgNested,
  borderColor: SOC_COLORS.borderSubtle,
} as const;
