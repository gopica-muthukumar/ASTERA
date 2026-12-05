import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Live Security Guard — Operator Console & Audit Trail",
  description:
    "Policy-enforcing runtime gateway operator dashboard, approval inbox, correlated audit trail, and attack evaluation console.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-[#929DA7] text-black selection:bg-[#D4AF7C] selection:text-black">
        {children}
      </body>
    </html>
  );
}
