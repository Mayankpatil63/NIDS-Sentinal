import type { ComponentType } from "react";
import type { AlertItem, ConnectionStatus, HealthStatus, SystemProfile, TrafficStat } from "@/types/nids";

export interface UserSystem3DCoreProps {
  systemProfile?: SystemProfile | null;
  health?: HealthStatus | null;
  connectionStatus: ConnectionStatus;
  alerts: AlertItem[];
  stats: TrafficStat | null;
  isFocused?: boolean;
  onReconnect?: () => void;
  onSelectAlert?: (alert: AlertItem) => void;
}

declare const UserSystem3DCore: ComponentType<UserSystem3DCoreProps>;
export default UserSystem3DCore;
