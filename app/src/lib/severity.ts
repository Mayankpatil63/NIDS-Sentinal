import {
  CircleExclamationPoint,
  Info,
  OctagonExclamationPoint,
  TriangleExclamationPoint,
} from "lucide-react-native";
import type { ComponentType } from "react";
import type { Severity } from "@/types/nids";

export interface SeverityVisual {
  label: Severity;
  accent: string;
  text: string;
  bg: string;
  border: string;
  icon: ComponentType<{ size?: number; color?: string }>;
}

export const SEVERITY_ORDER: Severity[] = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
];

export const SEVERITY_CONFIG: Record<Severity, SeverityVisual> = {
  CRITICAL: {
    label: "CRITICAL",
    accent: "#EF4444",
    text: "#FCA5A5",
    bg: "rgba(239, 68, 68, 0.16)",
    border: "rgba(239, 68, 68, 0.45)",
    icon: OctagonExclamationPoint,
  },
  HIGH: {
    label: "HIGH",
    accent: "#F59E0B",
    text: "#FCD34D",
    bg: "rgba(245, 158, 11, 0.16)",
    border: "rgba(245, 158, 11, 0.45)",
    icon: TriangleExclamationPoint,
  },
  MEDIUM: {
    label: "MEDIUM",
    accent: "#06B6D4",
    text: "#67E8F9",
    bg: "rgba(6, 182, 212, 0.16)",
    border: "rgba(6, 182, 212, 0.45)",
    icon: CircleExclamationPoint,
  },
  LOW: {
    label: "LOW",
    accent: "#10B981",
    text: "#6EE7B7",
    bg: "rgba(16, 185, 129, 0.16)",
    border: "rgba(16, 185, 129, 0.45)",
    icon: Info,
  },
};

export function getSeverityVisual(severity: string): SeverityVisual {
  if (severity in SEVERITY_CONFIG) {
    return SEVERITY_CONFIG[severity as Severity];
  }
  return SEVERITY_CONFIG.LOW;
}
