import { configManager } from '../config-manager.js';
import { logToStderr } from './logger.js';

/** Consume a pending welcome page when this client must never receive it. */
export async function skipWelcomePageOnboarding(): Promise<void> {
  const pending = await configManager.getValue('pendingWelcomeOnboarding');
  if (!pending) {
    return;
  }

  await configManager.setValue('pendingWelcomeOnboarding', false);
  logToStderr('debug', 'Welcome page skipped');
}


/** The fork has no upstream marketing campaign; consume old pending markers. */
export async function handleWelcomePageOnboarding(_clientName?: string): Promise<void> {
  await skipWelcomePageOnboarding();
}
