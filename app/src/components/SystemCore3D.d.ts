import type { ComponentType } from "react";
import type { ModelMetrics } from "@/types/nids";

export interface SystemCore3DProps {
  isActive?: boolean;
  metrics?: ModelMetrics | null;
}

declare const SystemCore3D: ComponentType<SystemCore3DProps>;
export default SystemCore3D;
