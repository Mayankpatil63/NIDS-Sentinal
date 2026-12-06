import React from "react";
import { ShieldExclamationPoint } from "lucide-react-native";

export interface ElectricLogoProps {
  src?: string;
  color?: string;
  glowColor?: string;
  scale?: number;
  intensity?: number;
  glow?: number;
  thickness?: number;
  strands?: number;
  bend?: number;
  crackle?: number;
  arcs?: number;
  flicker?: number;
  fill?: number;
  speed?: number;
  interactive?: boolean;
  cursorIntensity?: number;
  cursorRadius?: number;
  theme?: "dark" | "light";
  onRender?: (canvas: unknown) => void;
  className?: string;
  style?: Record<string, unknown>;
}

export default function ElectricLogo({ color = "#06B6D4" }: ElectricLogoProps) {
  return <ShieldExclamationPoint size={24} color={color} />;
}
