import type { Metadata } from "next";
import { headers } from "next/headers";
import "./globals.css";

export async function generateMetadata(): Promise<Metadata> {
  const requestHeaders = await headers();
  const host =
    requestHeaders.get("x-forwarded-host") ??
    requestHeaders.get("host") ??
    "localhost:3000";
  const protocol =
    requestHeaders.get("x-forwarded-proto") ??
    (host.startsWith("localhost") ? "http" : "https");
  const base = new URL(`${protocol}://${host}`);
  const socialImage = new URL("/og-v2.png", base).toString();

  return {
    metadataBase: base,
    title: "Sylph-TR Benchmark Console",
    description:
      "上传 Tamarin 协议代码，查看语法、可达性、安全性质与语义契约证据。",
    openGraph: {
      title: "Sylph-TR Benchmark Console",
      description: "Tamarin 协议检查与 Benchmark 任务评测。",
      type: "website",
      images: [{ url: socialImage, width: 1672, height: 909 }],
    },
    twitter: {
      card: "summary_large_image",
      title: "Sylph-TR Benchmark Console",
      description: "Tamarin 协议检查与 Benchmark 任务评测。",
      images: [socialImage],
    },
  };
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="zh-CN">
      <body>{children}</body>
    </html>
  );
}
