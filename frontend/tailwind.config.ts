import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#111110",
        panel: "#1a1a18",
        line: "#31312d",
        sand: "#e8e2d3",
        moss: "#99c27a",
        ember: "#e69a63",
        plum: "#ad91df",
      },
      boxShadow: { panel: "0 18px 55px rgba(0, 0, 0, .24)" },
    },
  },
  plugins: [],
} satisfies Config;
