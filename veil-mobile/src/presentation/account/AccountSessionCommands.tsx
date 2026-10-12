import React, { createContext, useContext, useMemo } from 'react';

/** Presentation command only. The App lifecycle owner binds the account epoch. */
type AccountSessionCommands = { endSession: () => Promise<void> };
const Context = createContext<AccountSessionCommands | null>(null);

export function AccountSessionCommandsProvider({ endSession, children }:
  AccountSessionCommands & { children: React.ReactNode }) {
  const commands = useMemo(() => ({ endSession }), [endSession]);
  return <Context.Provider value={commands}>{children}</Context.Provider>;
}

export const useAccountSessionCommands = () => useContext(Context);
