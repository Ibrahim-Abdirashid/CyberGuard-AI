import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = { title: "CyberGuard AI | Investigation workspace", description: "Evidence-first defensive security investigation." };
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
