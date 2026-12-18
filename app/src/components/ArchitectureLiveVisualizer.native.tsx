import React from "react";
import { Text, View } from "react-native";

export interface ArchitectureLiveVisualizerProps {
  isActive?: boolean;
  isReadOnly?: boolean;
  onRequestLogin?: () => void;
}

export default function ArchitectureLiveVisualizer(
  _props: ArchitectureLiveVisualizerProps
) {
  return (
    <View className="rounded-2xl border border-[#1E293B] bg-[#07090D] p-4">
      <Text className="text-xs font-bold text-[#67E8F9]">
        LIVE NIDS SYSTEM PIPELINE VISUALIZER
      </Text>
      <Text className="mt-1 text-xs text-[#9CA3AF]">
        60fps Canvas telemetry visualizer is available in the web dashboard.
      </Text>
    </View>
  );
}
