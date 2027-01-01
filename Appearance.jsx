import React, { createContext, useContext, useSyncExternalStore } from 'react';
import { createPortal } from 'react-dom';
import { Check, ShieldCheck } from 'lucide-react';

export const AppearanceContext = createContext(null);
export function AppearanceProvider({ children }) {
  const store = window.shieldAppearance;
  const preferences = useSyncExternalStore(store.subscribe, store.snapshot);
  return (
    <AppearanceContext.Provider value={{ ...preferences, update: store.update }}>
      {children}
      {createPortal(<LivePreview />, document.getElementById('liveSample'))}
    </AppearanceContext.Provider>
  );
}
function AccentChoice({ colour, label }) {
  const { accent, update } = useContext(AppearanceContext);
  return (
    <button
      aria-label={label + ' accent'}
      title={label}
      aria-pressed={accent === colour}
      style={{ background: colour }}
      onClick={() => update({ accent: colour })}
    >
      {accent === colour && <Check size={12} />}
    </button>
  );
}
function LivePreview() {
  const { density } = useContext(AppearanceContext);
  return (
    <>
      <ShieldCheck size={18} />
      <span>Live preview</span>
      <span className="swatches" style={{ gap: density === 'compact' ? 4 : 8 }}>
        <AccentChoice colour="#7c3aed" label="Violet" />
        <AccentChoice colour="#2563eb" label="Blue" />
        <AccentChoice colour="#087871" label="Teal" />
      </span>
    </>
  );
}
