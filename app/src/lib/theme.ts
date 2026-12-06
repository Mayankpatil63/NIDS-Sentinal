/**
 * Authoritative Obsidian Engineering Console tokens.
 * Clean matte surfaces, crisp structural hairlines, zero decorative bloat.
 */

export const SOC_COLORS = {
  bgCanvas: "#030407",
  bgSurface: "#090D14",
  bgSurfaceSolid: "#090D14",
  bgSurfaceGlass: "rgba(9, 13, 20, 0.94)",
  bgSurfaceElevated: "#0F1623",
  bgSurfaceHover: "#131C2B",
  bgNested: "#05080E",

  // Crisp structural borders without neon clutter
  borderSubtle: "#1E293B",
  borderStrong: "#334155",
  borderSpecularTop: "#273549",
  borderActiveCyan: "#0891B2",
  borderActiveEmerald: "#059669",
  borderActiveAmber: "#D97706",
  borderActiveCrimson: "#DC2626",

  // High-contrast readable text
  textPrimary: "#F8FAFC",
  textBody: "#E2E8F0",
  textSecondary: "#CBD5E1",
  textMuted: "#94A3B8",

  // Functional semantic accents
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
