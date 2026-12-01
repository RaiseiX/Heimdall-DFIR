import * as aiRouter from '../aiRouter';
import type { AiProvider } from './types';

export const provider: AiProvider = {
  id: 'ollama',
  kind: 'internal',
  probe: () => aiRouter.probe(),
  selectModel: (tier) => aiRouter.selectModel(tier),
  chat: (config) => aiRouter.chat(config),
  streamChat: (config) => aiRouter.streamChat(config),
  chatWithTools: (config) => aiRouter.chatWithTools(config),
  invalidateCache: () => aiRouter.invalidateCache(),
};
