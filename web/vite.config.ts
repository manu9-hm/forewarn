import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  base: "./", // works from any folder, GitHub Pages included
  server: { fs: { allow: [".."] } }, // the model lives next to this folder
});
