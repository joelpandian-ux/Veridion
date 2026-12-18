import type { Metadata } from "next";
import "./globals.css";
import { CONFIG_ELEMENT_ID, configScript, serverConfig } from "@/lib/config";
import { Shell } from "./shell";

// Render per request so runtime settings (UECP_API_URL etc.) come from the
// container's environment, not from whatever was set when the image was built.
export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Veridion console",
  description: "Cross-system policy and variance autopilot",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <script
          id={CONFIG_ELEMENT_ID}
          type="application/json"
          dangerouslySetInnerHTML={{ __html: configScript(serverConfig()) }}
        />
        <Shell>{children}</Shell>
      </body>
    </html>
  );
}
