"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { TENANT } from "@/lib/api";

const LINKS = [
  { href: "/", label: "Overview" },
  { href: "/evaluations", label: "Evaluations" },
  { href: "/approvals", label: "Approvals" },
  { href: "/policies", label: "Policies" },
];

export function Nav() {
  const path = usePathname();
  return (
    <nav>
      <div className="brand">Veridion</div>
      <div className="tenant">{TENANT}</div>
      {LINKS.map((l) => (
        <Link key={l.href} href={l.href} className={path === l.href ? "active" : ""}>
          {l.label}
        </Link>
      ))}
    </nav>
  );
}
