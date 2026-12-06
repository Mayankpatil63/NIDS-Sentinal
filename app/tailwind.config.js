/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: "class",
  content: ["./src/**/*.{js,jsx,ts,tsx}"],
  presets: [require("nativewind/preset")],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Roboto", "ui-sans-serif", "system-ui", "sans-serif"],
      },
      colors: {
        soc: {
          bg: "#090D16",
          card: "#111827",
          border: "#1F2937",
          emerald: "#10B981",
          amber: "#F59E0B",
          crimson: "#EF4444",
          cyan: "#06B6D4",
        },
      },
    },
  },
  plugins: [],
};
