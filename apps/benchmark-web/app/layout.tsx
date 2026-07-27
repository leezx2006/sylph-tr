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
  const socialImage = new URL("/og.png", base).toString();

  return {
    metadataBase: base,
    title: "Sylph-TR Benchmark Console",
    description:
      "面向 Tamarin 代码生成模型的三层验证、协议语料与漏洞变体控制台。",
    openGraph: {
      title: "Sylph-TR Benchmark Console",
      description: "13 个目标，三层验证链，真实 Tamarin 基线。",
      type: "website",
      images: [{ url: socialImage, width: 1672, height: 909 }],
    },
    twitter: {
      card: "summary_large_image",
      title: "Sylph-TR Benchmark Console",
      description: "13 个目标，三层验证链，真实 Tamarin 基线。",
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
