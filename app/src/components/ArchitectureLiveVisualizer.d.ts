import type { ComponentType } from "react";

export interface ArchitectureLiveVisualizerProps {
  isActive?: boolean;
  isReadOnly?: boolean;
  onRequestLogin?: () => void;
}

declare const ArchitectureLiveVisualizer: ComponentType<ArchitectureLiveVisualizerProps>;
export default ArchitectureLiveVisualizer;
