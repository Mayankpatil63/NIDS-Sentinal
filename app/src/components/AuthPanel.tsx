import React, { useState } from "react";
import {
  ActivityIndicator,
  Modal,
  Pressable,
  Text,
  TextInput,
  View,
} from "react-native";
import { Lock, LogIn, ShieldCheck, X } from "lucide-react-native";
import { SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import { useNidsStore } from "@/store/useNidsStore";

interface AuthCardProps {
  title: string;
  subtitle: string;
  onDismiss?: () => void;
}

function AuthCard({ title, subtitle, onDismiss }: AuthCardProps) {
  const [usernameInput, setUsernameInput] = useState("admin");
  const [passwordInput, setPasswordInput] = useState("");
  const signIn = useNidsStore((s) => s.signIn);
  const authError = useNidsStore((s) => s.authError);
  const isAuthPending = useNidsStore((s) => s.isAuthPending);

  const handleSubmit = () => {
    if (!usernameInput.trim() || !passwordInput) return;
    void signIn(usernameInput.trim(), passwordInput);
  };

  return (
    <View
      style={SURFACE_CARD_STYLE}
      className="w-full max-w-[440px] rounded-2xl border p-6"
    >
      <View className="flex-row items-start justify-between gap-3">
        <View className="flex-row items-center gap-3">
          <View className="h-11 w-11 items-center justify-center rounded-xl border border-[#22D3EE]/50 bg-[#06B6D4]/15">
            <ShieldCheck size={22} color="#67E8F9" />
          </View>
          <View className="flex-1">
            <Text className="text-lg font-black tracking-wide text-[#F8FAFC]">
              {title}
            </Text>
            <Text className="mt-0.5 text-xs text-[#94A3B8]">{subtitle}</Text>
          </View>
        </View>
        {onDismiss ? (
          <Pressable
            onPress={onDismiss}
            accessibilityRole="button"
            accessibilityLabel="Close sign-in dialog"
            style={SURFACE_NESTED_STYLE}
            className="h-9 w-9 items-center justify-center rounded-xl border"
          >
            <X size={16} color="#CBD5E1" />
          </Pressable>
        ) : null}
      </View>

      <View className="mt-5 gap-3.5">
        <View>
          <Text className="mb-1.5 text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
            Username
          </Text>
          <TextInput
            value={usernameInput}
            onChangeText={setUsernameInput}
            autoCapitalize="none"
            autoCorrect={false}
            placeholder="admin"
            placeholderTextColor="#64748B"
            style={SURFACE_NESTED_STYLE}
            className="rounded-xl border px-3.5 py-2.5 text-sm font-medium text-[#F8FAFC]"
          />
        </View>

        <View>
          <Text className="mb-1.5 text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
            Password
          </Text>
          <TextInput
            value={passwordInput}
            onChangeText={setPasswordInput}
            secureTextEntry={true}
            autoCapitalize="none"
            autoCorrect={false}
            placeholder="Enter access password"
            placeholderTextColor="#64748B"
            onSubmitEditing={handleSubmit}
            style={SURFACE_NESTED_STYLE}
            className="rounded-xl border px-3.5 py-2.5 text-sm font-medium text-[#F8FAFC]"
          />
        </View>

        {authError ? (
          <View className="rounded-xl border border-[#EF4444]/60 bg-[#EF4444]/15 px-3.5 py-2.5">
            <Text className="text-xs font-semibold text-[#FCA5A5]">
              {authError}
            </Text>
          </View>
        ) : null}

        <Pressable
          onPress={handleSubmit}
          disabled={isAuthPending || !usernameInput.trim() || !passwordInput}
          accessibilityRole="button"
          accessibilityLabel="Sign in to NIDS Sentinel"
          className="mt-1 min-h-[44px] flex-row items-center justify-center gap-2 rounded-xl border border-[#22D3EE] bg-[#06B6D4]/25 px-4 py-2.5"
          style={{
            opacity:
              isAuthPending || !usernameInput.trim() || !passwordInput ? 0.6 : 1,
          }}
        >
          {isAuthPending ? (
            <ActivityIndicator size="small" color="#67E8F9" />
          ) : (
            <LogIn size={16} color="#67E8F9" />
          )}
          <Text className="text-sm font-bold text-[#67E8F9]">
            {isAuthPending ? "Authenticating..." : "Sign In"}
          </Text>
        </Pressable>
      </View>

      <View className="mt-4 flex-row items-center gap-2 border-t border-[#1E293B] pt-3">
        <Lock size={13} color="#64748B" />
        <Text className="flex-1 text-[11px] text-[#94A3B8]">
          Signed bearer session protects capture controls, alert deletion, and dataset uploads.
        </Text>
      </View>
    </View>
  );
}

export function AuthGateOverlay() {
  return (
    <View
      style={{
        position: "absolute",
        top: 0,
        right: 0,
        bottom: 0,
        left: 0,
        zIndex: 9998,
        backgroundColor: "rgba(2, 3, 6, 0.94)",
        alignItems: "center",
        justifyContent: "center",
        padding: 20,
      }}
    >
      <AuthCard
        title="NIDS SENTINEL ACCESS"
        subtitle="Sign in with your SOC viewer or admin credentials."
      />
    </View>
  );
}

export function AuthLoginModal() {
  const showLoginModal = useNidsStore((s) => s.showLoginModal);
  const closeLoginModal = useNidsStore((s) => s.closeLoginModal);

  return (
    <Modal
      visible={showLoginModal}
      transparent={true}
      animationType="fade"
      onRequestClose={closeLoginModal}
    >
      <View
        style={{
          flex: 1,
          backgroundColor: "rgba(2, 3, 6, 0.84)",
          alignItems: "center",
          justifyContent: "center",
          padding: 20,
        }}
      >
        <AuthCard
          title="ELEVATE TO ADMIN"
          subtitle="Unlock capture switching, simulation controls, and alert management."
          onDismiss={closeLoginModal}
        />
      </View>
    </Modal>
  );
}
