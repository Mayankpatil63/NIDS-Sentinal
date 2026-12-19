import "../../global.css";
import React, { Component, useEffect, useState } from "react";
import { Platform, View } from "react-native";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { Tabs } from "expo-router";
import { StatusBar } from "expo-status-bar";
import { Activity, Database, Workflow } from "lucide-react-native";
import {
  SafeAreaProvider,
  initialWindowMetrics,
} from "react-native-safe-area-context";
import { AuthGateOverlay, AuthLoginModal } from "@/components/AuthPanel";
import GradientASCII from "@/components/GradientASCII";
import {
  SystemStatusScreen,
  type SystemSiteStatus,
} from "@/components/SystemStatusScreen";
import { fetchHealthStatus } from "@/lib/api";
import { useNidsStore } from "@/store/useNidsStore";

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
        <SystemStatusScreen
          status="critical_error"
          detailMessage={this.state.error.message}
          errorStack={this.state.error.stack ?? null}
          onRetry={() => {
            this.setState({ error: null });
          }}
        />
      );
    }
    return this.props.children;
  }
}

function SiteWideStatusGuard() {
  const previewStatusMode = useNidsStore((s) => s.previewStatusMode);
  const setPreviewStatusMode = useNidsStore((s) => s.setPreviewStatusMode);
  const authLoaded = useNidsStore((s) => s.authLoaded);
  const authEnabled = useNidsStore((s) => s.authEnabled);
  const allowPublicViewer = useNidsStore((s) => s.allowPublicViewer);
  const authenticated = useNidsStore((s) => s.authenticated);
  const loadAuthSession = useNidsStore((s) => s.loadAuthSession);
  const [degradedAcked, setDegradedAcked] = useState(false);

  const healthQuery = useQuery({
    queryKey: ["sitewide-system-health"],
    queryFn: fetchHealthStatus,
    refetchInterval: 6000,
    retry: 1,
  });

  useEffect(() => {
    if (healthQuery.data) {
      void loadAuthSession();
    }
  }, [healthQuery.data, loadAuthSession]);

  if (previewStatusMode) {
    return (
      <SystemStatusScreen
        status={previewStatusMode}
        isPreview={true}
        detailMessage={`Simulated site-wide outage preview (${previewStatusMode}).`}
        onRetry={() => void healthQuery.refetch()}
        onAcknowledgeDegraded={() => setPreviewStatusMode(null)}
        onExitPreview={() => setPreviewStatusMode(null)}
      />
    );
  }

  let liveStatus: SystemSiteStatus | null = null;
  let detailMsg: string | null = null;

  if (healthQuery.isError) {
    liveStatus = "offline";
    detailMsg =
      healthQuery.error instanceof Error
        ? healthQuery.error.message
        : "Cannot reach NIDS Sentinel FastAPI backend.";
  } else if (healthQuery.data) {
    const raw = (healthQuery.data.status || "").toLowerCase();
    if (raw === "maintenance") {
      liveStatus = "maintenance";
      detailMsg = healthQuery.data.fallback_reason ?? "Scheduled maintenance active.";
    } else if (raw === "critical_error") {
      liveStatus = "critical_error";
      detailMsg = healthQuery.data.fallback_reason ?? "Critical backend fault.";
    } else if ((raw === "degraded" || !healthQuery.data.models_loaded) && !degradedAcked) {
      liveStatus = "degraded";
      detailMsg =
        healthQuery.data.fallback_reason ??
        "ML/DL ensemble artifacts are not fully loaded; capture degraded.";
    }
  }

  if (!liveStatus) {
    if (authLoaded && authEnabled && !allowPublicViewer && !authenticated) {
      return <AuthGateOverlay />;
    }
    return <AuthLoginModal />;
  }

  return (
    <SystemStatusScreen
      status={liveStatus}
      detailMessage={detailMsg}
      onRetry={() => {
        setDegradedAcked(false);
        void healthQuery.refetch();
      }}
      onAcknowledgeDegraded={() => setDegradedAcked(true)}
    />
  );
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
        {/* Persistent WebGL binary (0/1) ASCII background behind all tabs:
            low gradientOpacity keeps the background deep black while high glyphOpacity + vivid cyan palette keep 0/1 digits crisp and luminous */}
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
              colors={["#0e7490", "#0891b2", "#22d3ee", "#67e8f9"]}
              shape="horizon"
              characters=" 01"
              cellSize={18}
              density={0.68}
              glyphOpacity={0.58}
              gradientOpacity={0.12}
              glow={0.18}
              flicker={0.14}
              softness={0.62}
              flow={0.45}
              speed={0.65}
              grain={0.03}
              mouseInteraction={true}
              clickEffect="wave"
              intro={true}
              style={{ width: "100%", height: "100%" }}
            />
          </View>
        ) : null}

        {/* Foreground application shell */}
        <View style={{ flex: 1, zIndex: 1, backgroundColor: "transparent" }}>
          <QueryClientProvider client={queryClient}>
            <StatusBar style="light" backgroundColor="#020306" />
            <SiteWideStatusGuard />
            <Tabs
              screenOptions={({ navigation }) => ({
                headerShown: false,
                lazy: true,
                tabBarStyle: {
                  backgroundColor: "rgba(5, 8, 15, 0.94)",
                  borderTopColor: "rgba(34, 211, 238, 0.24)",
                  borderTopWidth: 1,
                  height: 68,
                  paddingTop: 8,
                  paddingBottom: 9,
                },
                tabBarActiveTintColor: "#67E8F9",
                tabBarInactiveTintColor: "#CBD5E1",
                tabBarItemStyle: {
                  borderRadius: 12,
                  marginHorizontal: 8,
                },
                tabBarActiveBackgroundColor: "rgba(6, 182, 212, 0.16)",
                tabBarLabelStyle: {
                  fontSize: 12,
                  fontWeight: "700",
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
                  title: "How It Works",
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
