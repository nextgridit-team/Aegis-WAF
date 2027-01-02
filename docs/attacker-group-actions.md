# Attacker-view group actions

When many addresses behave alike, you can answer the whole group at once in the **Live** page under **Addresses that belong together**. Open that group and choose **Slow down**, **Check the browser** or **Block**. Slow down is the suggested choice because it is the easiest to live with for an ordinary visitor who happens to share an address with the attacker.

![Answering a group of addresses at once](graphics/attacker-group-actions.svg)

## What a group action is

A group action is one entry that applies to a list of addresses on the applications you pick. It has a reason and an end time: **1 hour** by default and **24 hours** at most. You can extend it, end the whole group with one click, or take a single address out. The assigned policies are not changed.

The three choices use the same protection Aegis already has:

- **Slow down** limits how fast each address may send requests (5 requests per second, with a burst of 10). A request over that is answered with `429` and retry after one second. This is the smallest budget that still lets a normal person browse.
- **Check the browser** sends the address through the existing browser verification page and remembers a passed check. An address that already passed is let through.
- **Block** refuses the address with the existing temporary-block refusal.

## Look first, then confirm

Choosing an action opens a preview before anything changes. It shows how many addresses are selected, how many of their recent requests looked normal, how many were signed in and which applications are affected. An address with normal use is marked and **not selected by default**; select it only when you are sure.

Some addresses can never be part of a group action: trusted addresses, your own network, the operator's own address and known proxies. The preview lists every one that was left out and why.

There is a limit of **16 addresses** in one action. That is the same limit as the source list of one temporary block, and it keeps one action small enough to review and finish inside the existing per-application capacity of 20 active blocks.

## New addresses are offered, not added

An action applies only to the addresses you confirmed in the preview. If more addresses join the same group later, the page offers to add them; nothing is added silently. Adding them keeps the 16-address limit and the same exclusions.

## The record

Creating, extending, ending, removing one address and adding addresses each make one entry in the audit trail. The entry for a new action names the action, the group, the reason, the person and the end. **View action report** on the action opens the [action report](management-api/36-action-report.md) (`kind=group_action`), which shows what the action stopped, whom it hit and whether it is worth keeping.

Agents can do the same through the management API and MCP: `POST /api/attacker-group-actions/preview`, then the create, extend, end and member routes, all in [the API reference](management-api/38-attacker-group-actions.md). They need the same preview, simulation receipt and permissions as a temporary block. A key limited to certain applications reaches only those, and a key that may only strengthen protection is held to its lifetime and active-block limits; one group action counts as many blocks as it has addresses.
