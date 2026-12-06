import React from "react";
import { Text, View } from "react-native";
import type { UserSystem3DCoreProps } from "./UserSystem3DCore.d";

export default function UserSystem3DCore({
  systemProfile,
  connectionStatus,
  alerts,
}: UserSystem3DCoreProps) {
  return (
    <View className="rounded-2xl border border-[#334155] bg-[#0A0F1A] p-4">
      <Text className="text-sm font-bold text-[#67E8F9]">
        3D System Core · {systemProfile?.hostname ?? "Local Workstation"}
      </Text>
      <Text className="mt-1 text-xs text-[#CBD5E1]">
        Status: {connectionStatus.toUpperCase()} · Live alerts observed: {alerts.length}
      </Text>
    </View>
  );
}
