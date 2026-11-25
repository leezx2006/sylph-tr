import type { Metadata } from "next";
import { headers } from "next/headers";
import "./globals.css";
import "./appearance.css";
import "./studio.css";
import "./workbench.css";
import "./workbench-flow.css";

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
  const socialImage = new URL("/og-workbench.png", base).toString();

  return {
    metadataBase: base,
    title: "sylphtr · 协议生成与可信验证控制台",
    description:
      "从协议需求、检索证据和模型生成，到 Tamarin 验证、义务闭包与受约束修复的一体化研究控制台。",
    openGraph: {
      title: "sylphtr · 协议生成与可信验证控制台",
      description: "真实连接 RAG、DeepSeek 与 Tamarin 的协议研究工作台。",
      type: "website",
      images: [{ url: socialImage, width: 1712, height: 923 }],
    },
    twitter: {
      card: "summary_large_image",
      title: "sylphtr · 协议生成与可信验证控制台",
      description: "真实连接 RAG、DeepSeek 与 Tamarin 的协议研究工作台。",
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
