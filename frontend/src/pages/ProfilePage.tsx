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
      <h1 className="text-xl font-semibold">Profile</h1>
      {notice && (
        <div role="status" className="rounded-[6px] border border-[#1F2B45] bg-[#141D31] px-3 py-2 text-sm text-[#8B98AD]">
          {notice}
        </div>
      )}
      <Panel title="Local operator settings">
        <label className="block max-w-md text-sm">
          Operator name
          <input
            type="text"
            value={name}
            onChange={(event) => setName(event.target.value)}
            className="mt-1 h-10 w-full rounded-[6px] border border-[#1F2B45] bg-[#141D31] px-3"
          />
        </label>
        <p className="mt-2 text-xs text-[#8B98AD]">
          Stored locally in this browser. Backend approval auditing is not role-based.
        </p>
        <Button variant="primary" className="mt-3" onClick={saveLocalSettings}>
          Save Local Settings
        </Button>
      </Panel>
    </div>
  );
}
