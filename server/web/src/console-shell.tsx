import { useEffect, useState, type ReactNode } from "react";
import { Moon, Network, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";

export function Brand() {
  return (
    <span className="brand">
      <span className="brand-symbol">
        <Network aria-hidden="true" />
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
    document.documentElement.classList.toggle("dark", dark);
    try {
      localStorage.setItem("nethub-theme", dark ? "dark" : "light");
    } catch {
      /* Theme persistence is optional. */
    }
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
