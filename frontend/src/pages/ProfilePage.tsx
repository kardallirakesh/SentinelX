import { useState } from 'react';
import { Button, Panel } from '../components/common';

export function ProfilePage() {
  const [name, setName] = useState(
    () => window.localStorage.getItem('sentinelx.operatorName') ?? '',
  );
  const [notice, setNotice] = useState<string | null>(null);

  const saveLocalSettings = () => {
    if (!name.trim()) {
      setNotice('Operator name is required before approving or rejecting an action.');
      return;
    }
    window.localStorage.setItem('sentinelx.operatorName', name.trim());
    setNotice('Local operator settings saved.');
  };

  return (
    <div className="space-y-4">
      <p className="text-[12.5px] text-[#8E8E9E]">Manage local operator preferences</p>
      {notice && (
        <div
          role="status"
          className="rounded-[10px] border border-[#2A2A3A] bg-[#16161F] px-4 py-2.5 text-[12.5px] text-[#C4B5FD]"
        >
          {notice}
        </div>
      )}
      <Panel title="Local operator settings">
        <label className="block max-w-md text-[12.5px] text-[#9E9EAE]">
          Operator name
          <input
            type="text"
            value={name}
            onChange={(event) => setName(event.target.value)}
            className="netops-input mt-1.5 h-10 w-full rounded-[8px] px-3 text-sm"
          />
        </label>
        <p className="mt-2.5 text-[12px] text-[#7E7E90]">
          Stored locally in this browser. Backend approval auditing is not role-based.
        </p>
        <Button variant="primary" className="mt-4" onClick={saveLocalSettings}>
          Save Local Settings
        </Button>
      </Panel>
    </div>
  );
}
