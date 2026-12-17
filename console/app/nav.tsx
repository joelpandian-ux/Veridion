"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { signOut } from "@/lib/auth";
import { useCan, useMe } from "@/lib/session";

export function Nav() {
  const path = usePathname();
  const me = useMe();
  const canManageClients = useCan("manage_clients");
  const links = [
    { href: "/", label: "Overview" },
    { href: "/evaluations", label: "Evaluations" },
    { href: "/approvals", label: "Approvals" },
    { href: "/policies", label: "Policies" },
    { href: "/compiler", label: "Policy compiler" },
    { href: "/discovery", label: "Discovery" },
    { href: "/variance", label: "Margin variance" },
    { href: "/entities", label: "Entities" },
    { href: "/lineage", label: "Lineage and evidence" },
    { href: "/retail", label: "Retail" },
    { href: "/manufacturing", label: "Manufacturing" },
    { href: "/healthcare", label: "Healthcare" },
    { href: "/compliance", label: "Compliance evidence" },
    { href: "/edge", label: "Edge nodes and archive" },
    ...(canManageClients ? [{ href: "/clients", label: "API clients" }] : []),
  ];
  return (
    <nav>
      <div className="brand">Veridion</div>
      <div className="tenant">{me.tenant_id}</div>
      {links.map((l) => (
        <Link key={l.href} href={l.href} className={path === l.href ? "active" : ""}>
          {l.label}
        </Link>
      ))}
      <div className="who">
        <div>{me.email ?? me.subject}</div>
        <div className="small">{me.roles.join(", ") || "no roles"}</div>
        <button onClick={() => void signOut()}>Sign out</button>
      </div>
    </nav>
  );
}
