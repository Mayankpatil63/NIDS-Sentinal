/**
 * Semantic Obsidian Cyber-Command design tokens (better-colors + better-ui).
 */

export const SOC_COLORS = {
  // Deep black canvas behind crisp glowing GradientASCII 0/1 digits
  bgCanvas: "#020306",
  bgSurface: "#0A0F1A",
  bgSurfaceSolid: "#090D16",
  bgSurfaceGlass: "rgba(9, 13, 22, 0.90)",
  bgSurfaceElevated: "rgba(14, 20, 34, 0.94)",
  bgSurfaceHover: "rgba(18, 28, 48, 0.96)",
  bgNested: "rgba(5, 8, 15, 0.92)",

  // Clean structural hairlines & interactive borders
  borderSubtle: "rgba(148, 163, 184, 0.24)",
  borderStrong: "rgba(148, 163, 184, 0.42)",
  borderSpecularTop: "rgba(255, 255, 255, 0.14)",
  borderActiveCyan: "#22D3EE",
  borderActiveEmerald: "#10B981",
  borderActiveAmber: "#F59E0B",
  borderActiveCrimson: "#EF4444",

  // Crisp accessible foreground text
  textPrimary: "#F8FAFC",
  textBody: "#E2E8F0",
  textSecondary: "#CBD5E1",
  textMuted: "#94A3B8",

  // Semantic accents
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
