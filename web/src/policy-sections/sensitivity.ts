import { mountSensitivity, sensitivityMarkup } from "../signature-sensitivity";
import { groups } from "./groups";
import type { PolicySection } from "./types";

export function markup() {
  return sensitivityMarkup();
}

export function mount(form: HTMLFormElement) {
  mountSensitivity(form);
}

const sensitivity: PolicySection = {
  id: "sensitivity",
  group: groups.signatures,
  markup,
  mount,
};
export default sensitivity;
