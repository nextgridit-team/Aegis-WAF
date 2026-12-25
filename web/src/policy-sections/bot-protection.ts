import { botChallengeMarkup, readBotChallenge } from "../bot-challenge";
import { checkField } from "./fields";
import { groups } from "./groups";
import type { PolicyFormContext, PolicySection } from "./types";

export function markup(c: PolicyFormContext) {
  const { spec } = c;
  return `${checkField("bot_enabled", "Enable anti-bot signals", spec.bot_enabled)}${botChallengeMarkup(spec.bot_challenge)}${checkField("block_empty_user_agent", "Flag missing User-Agent", spec.block_empty_user_agent)}`;
}

export function mount() {
  return (f: FormData) => ({
    spec: {
      bot_enabled: f.has("bot_enabled"),
      bot_challenge: readBotChallenge(f),
      block_empty_user_agent: f.has("block_empty_user_agent"),
    },
  });
}

const botProtection: PolicySection = {
  id: "bot-protection",
  group: groups.traffic,
  markup,
  mount,
};
export default botProtection;
