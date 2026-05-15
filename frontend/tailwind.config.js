/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        starknet: { DEFAULT: "#6B3FA0", light: "#9B6DD7", dark: "#4A2B70" },
      },
    },
  },
  plugins: [],
}
