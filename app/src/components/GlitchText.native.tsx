import React from "react";
import { Text } from "react-native";

export interface GlitchTextProps {
  children: string;
  mode?: "slices" | "rgb" | "scan" | "noise";
  trigger?: "always" | "hover" | "click";
  speed?: number;
  intensity?: number;
  burstDuration?: number;
  flicker?: boolean;
  offset?: number;
  skew?: number;
  enableShadows?: boolean;
  shadowColors?: [string, string];
  color?: string;
  fontSize?: number | string;
  fontWeight?: number | string;
  enableOnHover?: boolean;
  className?: string;
  style?: Record<string, unknown>;
}

export default function GlitchText({
  children,
  color = "#F9FAFB",
  fontSize = 20,
  fontWeight = "900",
}: GlitchTextProps) {
  const numericSize = typeof fontSize === "number" ? fontSize : 20;
  return (
    <Text
      style={{
        color,
        fontSize: numericSize,
        fontWeight: String(fontWeight) as "900",
        fontFamily: "Roboto",
      }}
    >
      {children}
    </Text>
  );
}
