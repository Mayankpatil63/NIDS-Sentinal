import "../../global.css";
import React, { Component, useState } from "react";
import { Platform, ScrollView, Text, View } from "react-native";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Tabs } from "expo-router";
import { StatusBar } from "expo-status-bar";
import { Activity, Database, Workflow } from "lucide-react-native";
import {
  SafeAreaProvider,
  initialWindowMetrics,
} from "react-native-safe-area-context";
import GradientASCII from "@/components/GradientASCII";
import GlitchText from "@/components/GlitchText";

class RootErrorBoundary extends Component<
  { children: React.ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <View
          style={{
            flex: 1,
            backgroundColor: "#090D16",
            padding: 24,
            justifyContent: "center",
          }}
        >
          <View
            style={{
              backgroundColor: "#111827",
              borderColor: "#EF4444",
              borderWidth: 1,
              borderRadius: 12,
              padding: 16,
              maxWidth: 720,
              alignSelf: "center",
              width: "100%",
            }}
          >
            <GlitchText
              mode="slices"
              trigger="always"
              speed={0.8}
              intensity={0.5}
              offset={6}
              fontSize={16}
              fontWeight={700}
              color="#FCA5A5"
              shadowColors={["#ef4444", "#06b6d4"]}
            >
              NIDS Sentinel UI Runtime Error
            </GlitchText>
            <ScrollView style={{ maxHeight: 300, marginTop: 10 }}>
              <Text style={{ color: "#F9FAFB", fontSize: 13 }}>
                {this.state.error.message}
              </Text>
              {this.state.error.stack ? (
                <Text style={{ color: "#9CA3AF", fontSize: 11, marginTop: 8 }}>
                  {this.state.error.stack}
                </Text>
              ) : null}
            </ScrollView>
          </View>
        </View>
      );
    }
    return this.props.children;
  }
}

export default function RootLayout() {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            retry: 1,
            staleTime: 5000,
          },
        },
      })
  );

  return (
    <RootErrorBoundary>
      <SafeAreaProvider
        initialMetrics={initialWindowMetrics}
        style={{ flex: 1, backgroundColor: "#020306", position: "relative" }}
      >
        {/* Persistent WebGL binary (0/1) ASCII background behind all tabs with obsidian scrim */}
        {Platform.OS === "web" ? (
          <View
            pointerEvents="none"
            style={{
              position: "fixed" as unknown as "absolute",
              top: 0,
              right: 0,
              bottom: 0,
              left: 0,
              zIndex: 0,
              overflow: "hidden",
              backgroundColor: "#020306",
            }}
          >
            <GradientASCII
              colors={["#020408", "#07182d", "#083344", "#0e7490"]}
              shape="horizon"
              characters=" 01"
              cellSize={18}
              density={0.78}
              glyphOpacity={0.5}
              gradientOpacity={0.34}
              glow={0.14}
              flicker={0.18}
              softness={0.68}
              flow={0.5}
              speed={0.7}
              grain={0.05}
              mouseInteraction={true}
              clickEffect="wave"
              intro={true}
              style={{ width: "100%", height: "100%" }}
            />
            <View
              pointerEvents="none"
              style={{
                position: "absolute",
                top: 0,
                right: 0,
                bottom: 0,
                left: 0,
                backgroundColor: "rgba(1, 2, 5, 0.50)",
              }}
            />
          </View>
        ) : null}

        {/* Foreground application shell */}
        <View style={{ flex: 1, zIndex: 1, backgroundColor: "transparent" }}>
          <QueryClientProvider client={queryClient}>
            <StatusBar style="light" backgroundColor="#020306" />
            <Tabs
              screenOptions={({ navigation }) => ({
                headerShown: false,
                lazy: true,
                tabBarStyle: {
                  backgroundColor: "rgba(3, 5, 10, 0.94)",
                  borderTopColor: "rgba(34, 211, 238, 0.22)",
                  borderTopWidth: 1,
                  height: 66,
                  paddingTop: 7,
                  paddingBottom: 9,
                },
                tabBarActiveTintColor: "#22D3EE",
                tabBarInactiveTintColor: "#94A3B8",
                tabBarItemStyle: {
                  borderRadius: 12,
                  marginHorizontal: 6,
                },
                tabBarActiveBackgroundColor: "rgba(6, 182, 212, 0.10)",
                tabBarLabelStyle: {
                  fontSize: 11,
                  fontWeight: "600",
                  fontFamily: "Roboto",
                },
                sceneStyle: {
                  backgroundColor: "transparent",
                  display: navigation.isFocused() ? "flex" : "none",
                },
              })}
            >
              <Tabs.Screen
                name="index"
                options={{
                  title: "Live Monitor",
                  tabBarIcon: ({ color, size }) => (
                    <Activity size={size} color={color} />
                  ),
                }}
              />
              <Tabs.Screen
                name="alerts"
                options={{
                  title: "Alert History",
                  tabBarIcon: ({ color, size }) => (
                    <Database size={size} color={color} />
                  ),
                }}
              />
              <Tabs.Screen
                name="architecture"
                options={{
                  title: "Architecture",
                  tabBarIcon: ({ color, size }) => (
                    <Workflow size={size} color={color} />
                  ),
                }}
              />
            </Tabs>
          </QueryClientProvider>
        </View>
      </SafeAreaProvider>
    </RootErrorBoundary>
  );
}
