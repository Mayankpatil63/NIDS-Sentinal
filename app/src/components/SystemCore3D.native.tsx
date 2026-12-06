import React from "react";
import { Text, View } from "react-native";

export default function SystemCore3D() {
  return (
    <View className="rounded-2xl border border-[#334155] bg-[#070B14] p-4">
      <Text className="text-sm font-bold text-[#F8FAFC]">
        3D Holographic System Core
      </Text>
      <Text className="mt-1 text-xs text-[#CBD5E1]">
        Interactive WebGL 3D system-health sphere is available on the web interface.
      </Text>
    </View>
  );
}
