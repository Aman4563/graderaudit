import { run } from "./run";

declare global {
  interface Window {
    graderaudit: { run: typeof run };
  }
}

window.graderaudit = { run };
