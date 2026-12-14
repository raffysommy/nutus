// SPDX-License-Identifier: GPL-3.0-or-later
// Messages between the extension's parts and the native host
// (protocol/local-api.md).

/** Name of the native messaging host installed by `nutus setup-browser`. */
export const NATIVE_HOST = "dev.nutus.native_host";

export interface Account {
  id: string;
  label: string;
  origins: string[];
}

/** The daemon API's response, as the native host relays it. */
export interface HostResponse {
  ok: boolean;
  error?: string;
  status?: { connected: boolean; phone?: string };
  accounts?: Account[];
  code?: string;
  valid_for?: number;
}

/** Content script → background. The origin is never part of it. */
export interface FillRequest {
  type: "fill";
  account?: string;
}

/** Popup → background. */
export type PopupRequest = { type: "overview" } | { type: "sync" };

export interface FillReply {
  ok: boolean;
  code?: string;
  valid_for?: number;
  error?: string;
  /** Present when several accounts allow the site: ask the user. */
  accounts?: { id: string; label: string }[];
}

export interface Overview {
  ok: boolean;
  error?: string;
  connected: boolean;
  phone?: string;
  accounts: Account[];
  /** Allow-listed origins the user has not granted to the extension yet. */
  missing: string[];
}

/** Match pattern for one origin. */
export const pattern = (origin: string): string => `${origin}/*`;
