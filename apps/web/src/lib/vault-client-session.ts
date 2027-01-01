import type { VaultStatus } from "@password-manager/shared/types";
import { AppError } from "./i18n/errors";

export class VaultSessionChangedError extends AppError {
  constructor() { super("sessionChanged"); }
}

// Fence promises at the transport boundary, including dialogs outside App's state.
export class VaultClientSession {
  private state: VaultStatus | null = null;
  private revision = 0;
  private control = 0;
  private blockedSessionId: string | null = null;
  // The sessions that a lock, an unlock or maintenance in progress began with. Each settles its own in the desktop.
  private readonly changing: string[] = [];
  private readonly listeners = new Set<(state: VaultStatus) => void>();

  subscribe(listener: (state: VaultStatus) => void) {
    this.listeners.add(listener);
    if (this.state) listener(this.state);
    return () => { this.listeners.delete(listener); };
  }

  observe(state: VaultStatus, expectedRevision = this.revision) {
    if (expectedRevision !== this.revision && state.sessionId !== this.state?.sessionId) {
      throw new VaultSessionChangedError();
    }
    // Reconnecting must not resurrect a view that was cleared locally. Unlock anew.
    if (state.sessionId === this.blockedSessionId && state.isUnlocked) {
      state = { ...state, isUnlocked: false, lockReason: undefined };
    } else if (state.sessionId !== this.blockedSessionId) {
      this.blockedSessionId = null;
    }
    if (this.state?.sessionId !== state.sessionId || this.state.isUnlocked !== state.isUnlocked ||
        this.state.isConfigured !== state.isConfigured || this.state.lockReason !== state.lockReason ||
        this.state.maintenance?.state !== state.maintenance?.state || this.state.maintenance?.format !== state.maintenance?.format ||
        this.state.maintenance?.operation !== state.maintenance?.operation || this.state.maintenance?.recoveryOperation !== state.maintenance?.recoveryOperation ||
        this.state.maintenance?.sourceSessionId !== state.maintenance?.sourceSessionId) {
      this.state = state;
      this.revision++;
      for (const listener of this.listeners) listener(state);
    } else if (this.state.autoLockMinutes !== state.autoLockMinutes || this.state.idleTimeoutMs !== state.idleTimeoutMs ||
        this.state.recoveryKey?.enabled !== state.recoveryKey?.enabled || this.state.recoveryKey?.keyId !== state.recoveryKey?.keyId ||
        JSON.stringify(this.state.windowsHello) !== JSON.stringify(state.windowsHello)) {
      // A new auto-lock time, recovery key or Windows Hello state is shown, but it is the same session, so calls in progress stay valid.
      this.state = state;
      for (const listener of this.listeners) listener(state);
    }
    return state;
  }

  lockLocally() {
    if (this.state?.isUnlocked) {
      this.blockedSessionId = this.state.sessionId;
      this.observe({ ...this.state, isUnlocked: false, lockReason: undefined });
    }
  }

  /**
   * The session this view has locked while the desktop may still hold its key, as after an answer that
   * never came. A lock in the desktop always starts a new session, so the same one means it did not lock.
   */
  get sessionToLock() {
    const id = this.blockedSessionId;
    return id !== null && this.state?.isUnlocked === false && this.state.sessionId === id && !this.changing.includes(id) ? id : null;
  }

  private endChange(sessionId: string) { this.changing.splice(this.changing.indexOf(sessionId), 1); }

  requireSessionId() {
    if (!this.state?.isUnlocked) throw new VaultSessionChangedError();
    return this.state.sessionId;
  }

  async readStatus(read: () => Promise<VaultStatus>) {
    const revision = this.revision;
    let state: VaultStatus;
    try { state = await read(); }
    catch (error) {
      // A read that fails late says nothing about a session that began meanwhile, and must not lock it.
      if (revision !== this.revision) throw new VaultSessionChangedError();
      throw error;
    }
    return this.observe(state, revision);
  }

  async change(action: (sessionId: string) => Promise<VaultStatus>) {
    if (!this.state) throw new VaultSessionChangedError();
    const sessionId = this.state.sessionId;
    const control = ++this.control;
    const revision = ++this.revision;
    this.changing.push(sessionId);
    let state: VaultStatus;
    try { state = await action(sessionId); }
    finally { this.endChange(sessionId); }
    if (control !== this.control) throw new VaultSessionChangedError();
    return this.observe(state, revision);
  }

  async maintain(action: (sessionId: string) => Promise<VaultStatus>, read: () => Promise<VaultStatus>) {
    if (!this.state) throw new VaultSessionChangedError();
    const sessionId = this.state.sessionId, control = ++this.control;
    ++this.revision; this.lockLocally();
    this.changing.push(sessionId);
    try {
      try { await action(sessionId); }
      finally {
        if (control === this.control) {
          try { await this.readStatus(read); }
          catch (error) { if (!(error instanceof VaultSessionChangedError)) this.lockLocally(); throw error; }
        }
      }
    } finally { this.endChange(sessionId); }
    if (control !== this.control || !this.state) throw new VaultSessionChangedError();
    return this.state;
  }

  async run<T>(action: (sessionId: string) => Promise<T>, read: () => Promise<VaultStatus>): Promise<T> {
    const revision = this.revision;
    const sessionId = this.state?.sessionId;
    if (!this.state?.isUnlocked || !sessionId) throw new VaultSessionChangedError();
    const assertCurrent = () => {
      if (revision !== this.revision || sessionId !== this.state?.sessionId || !this.state?.isUnlocked) {
        throw new VaultSessionChangedError();
      }
    };
    try {
      const result = await action(sessionId);
      assertCurrent();
      this.observe(await read(), revision);
      assertCurrent();
      return result;
    } catch (error) {
      if (revision === this.revision) {
        try { this.observe(await read(), revision); }
        catch (statusError) { if (revision === this.revision && !(statusError instanceof VaultSessionChangedError)) this.lockLocally(); }
      }
      assertCurrent();
      throw error;
    }
  }
}
