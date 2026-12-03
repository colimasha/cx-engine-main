import React from "react";
import { Text, View } from "react-native";
import { BadgeCheck, ShieldAlert, ShieldCheck, ShieldX } from "lucide-react-native";
import type { Verdict } from "../index.js";

const META: Record<Verdict, { label: string; color: string; Icon: typeof ShieldCheck }> = {
  trusted: { label: "Trusted source", color: "#2563eb", Icon: BadgeCheck },
  clean: { label: "No threats found", color: "#16a34a", Icon: ShieldCheck },
  suspicious: { label: "Review suggested", color: "#d97706", Icon: ShieldAlert },
  malicious: { label: "Malware detected", color: "#dc2626", Icon: ShieldX },
};

export function ShieldBadge({ verdict, size = 16 }: { verdict: Verdict; size?: number }) {
  const { label, color, Icon } = META[verdict];
  return (
    <View style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>
      <Icon size={size} color={color} />
      <Text style={{ color, fontSize: size - 2, fontWeight: "600" }}>{label}</Text>
    </View>
  );
}
