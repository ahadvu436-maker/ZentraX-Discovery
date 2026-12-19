import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ZentraX Discovery | Security Overview",
  description: "Evidence-led, read-only infrastructure discovery dashboard.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
