import { useState } from "react";
import { Moon, Sun } from "lucide-react";

import { applyTheme, currentTheme, type Theme } from "../lib/theme";

/**
 * The light/dark switch.
 *
 * Its own component because it belongs on the sign-in and password
 * screens too, and those render before the application shell exists.
 */
export default function ThemeToggle({ className }: { className?: string }) {
  // index.html sets data-theme before the first paint, so this reads the
  // theme already in effect rather than deciding it a second time.
  const [theme, setTheme] = useState<Theme>(() => currentTheme());

  function toggle() {
    const next: Theme = theme === "dark" ? "light" : "dark";
    applyTheme(next);
    setTheme(next);
  }

  const label = theme === "dark" ? "Switch to light mode" : "Switch to dark mode";

  return (
    <button
      // Without this the button submits the sign-in form it sits inside.
      type="button"
      className={className ?? "icon-button"}
      onClick={toggle}
      title={label}
      aria-label={label}
    >
      {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
    </button>
  );
}
