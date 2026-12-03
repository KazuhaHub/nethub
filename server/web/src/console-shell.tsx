import { useEffect, useState, type ReactNode } from "react";
import { Moon, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";

export function Brand() {
  return (
    <span className="brand">
      <span className="brand-symbol">
        <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
          <circle cx="5" cy="10" r="2.2" fill="var(--accent)" />
          <circle cx="15" cy="5" r="2.2" fill="var(--accent)" />
          <circle cx="15" cy="15" r="2.2" fill="var(--accent)" />
          <path
            d="M7 9l6-3M7 11l6 3"
            stroke="var(--accent)"
            strokeWidth="1.6"
            strokeLinecap="round"
          />
        </svg>
      </span>
      NetHub
    </span>
  );
}

export function ThemeButton() {
  const [dark, setDark] = useState(() => {
    try {
      const saved = localStorage.getItem("nethub-theme");
      return saved
        ? saved === "dark"
        : matchMedia("(prefers-color-scheme: dark)").matches;
    } catch {
      return false;
    }
  });
  useEffect(() => {
    const root = document.documentElement;
    // Controls use colour transitions; suppress them for the switch so no
    // light-themed frame is painted while dark styles are settling.
    root.classList.add("theme-switching");
    root.classList.toggle("dark", dark);
    void root.offsetHeight;
    const frame = requestAnimationFrame(() =>
      root.classList.remove("theme-switching"),
    );
    try {
      localStorage.setItem("nethub-theme", dark ? "dark" : "light");
    } catch {
      /* Theme persistence is optional. */
    }
    return () => {
      cancelAnimationFrame(frame);
      root.classList.remove("theme-switching");
    };
  }, [dark]);
  return (
    <Button
      variant="ghost"
      size="icon"
      onClick={() => setDark(!dark)}
      aria-label={dark ? "Use light theme" : "Use dark theme"}
    >
      {dark ? <Sun /> : <Moon />}
    </Button>
  );
}

export function AccountPage({
  title,
  children,
  busy,
}: {
  title: string;
  children: ReactNode;
  busy?: boolean;
}) {
  return (
    <main className="account-page">
      <header>
        <Brand />
        <ThemeButton />
      </header>
      <section className="signin-form-wrap" aria-busy={busy}>
        <h1>{title}</h1>
        {children}
      </section>
    </main>
  );
}

export function Crumbs({
  trail,
  current,
}: {
  trail: { href?: string; label: string }[];
  current: string;
}) {
  return (
    <nav className="crumbs" aria-label="Breadcrumb">
      {trail.map((item) => (
        <span key={item.label}>
          {item.href ? <a href={item.href}>{item.label}</a> : item.label}{" "}
          <span aria-hidden="true">/</span>
        </span>
      ))}
      <strong aria-current="page">{current}</strong>
    </nav>
  );
}
