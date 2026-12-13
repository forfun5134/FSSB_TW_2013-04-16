import type { AccountRecord, StoredCharacter } from "../storage/store.ts";

export type ConnectionStage =
  | "handshake"
  | "connected"
  | "channel_select"
  | "entering_channel"
  | "lobby"
  | "switching"
  | "room";

export type RedirectSlot = "B" | "C";

export interface PendingRedirect {
  slot: RedirectSlot;
  accountKey: string;
  account: string;
  peerIp: string;
  channelId: number;
  ticket: string;
  sessionToken: string;
  expiresAt: number;
}

export interface AuthSession {
  account: AccountRecord;
  sessionToken: string;
}

export interface RoomConnection {
  account: AccountRecord | null;
  stage: ConnectionStage;
  channelId: number;
  room: GameRoom | null;
  lastChatAt: number;
  send(pid: number, payload?: Uint8Array): void;
  closeAfterFlush(): void;
}

export interface RoomMember {
  connection: RoomConnection;
  character: StoredCharacter;
  team: 0 | 1;
  slot: number;
  chief: boolean;
  ready: boolean;
}

export interface GameRoom {
  roomNo: number;
  channelId: number;
  title: string;
  password: string;
  maxPlayers: 2 | 4 | 6;
  mapId: number;
  gameType: number;
  subMode: number;
  playing: boolean;
  members: Map<string, RoomMember>;
}
