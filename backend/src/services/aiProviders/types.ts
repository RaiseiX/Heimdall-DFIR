import type * as aiRouter from '../aiRouter';

export type ProviderKind = 'internal' | 'external';

export type ChatConfig = Parameters<typeof aiRouter.chat>[0];
export type StreamChatConfig = Parameters<typeof aiRouter.streamChat>[0];
export type ToolsConfig = Parameters<typeof aiRouter.chatWithTools>[0];
export type ToolsResult = Awaited<ReturnType<typeof aiRouter.chatWithTools>>;
export type ProbeResult = Awaited<ReturnType<typeof aiRouter.probe>>;
export type TaskTier = aiRouter.TaskTier;

export interface AiProvider {
  readonly id: string;
  readonly kind: ProviderKind;
  probe(): Promise<ProbeResult>;
  selectModel(tier: TaskTier): Promise<string>;
  chat(config: ChatConfig): Promise<string>;
  streamChat(config: StreamChatConfig): Promise<void>;
  chatWithTools(config: ToolsConfig): Promise<ToolsResult>;
  invalidateCache(): void;
}

export interface AiCallContext {
  caseId: string;
  userId: string;
  ip?: string | null;
}

export interface AiUsage {
  promptTokens?: number;
  completionTokens?: number;
}

export interface GuardedExtras {
  context?: AiCallContext;
  onUsage?: (usage: AiUsage) => void;
}

export type GuardedChatConfig = ChatConfig & GuardedExtras;
export type GuardedStreamConfig = StreamChatConfig & GuardedExtras;
export type GuardedToolsConfig = ToolsConfig & GuardedExtras;
