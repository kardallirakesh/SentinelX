import { useEffect, useState } from 'react';

interface CyberNetworkTopologyProps {
  primaryHostname: string;
}

/**
 * Custom 3D-inspired isometric SVG cyber network showing the conceptual
 * telemetry path between monitored Linux hosts, FastAPI detection, and AI triage.
 */
export function CyberNetworkTopology({
  primaryHostname,
}: CyberNetworkTopologyProps) {
  const [prefersReducedMotion, setPrefersReducedMotion] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false,
  );

  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return;
    const mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');

    const handleChange = (event: MediaQueryListEvent) => {
      setPrefersReducedMotion(event.matches);
    };

    mediaQuery.addEventListener('change', handleChange);
    return () => mediaQuery.removeEventListener('change', handleChange);
  }, []);

  return (
    <div className="relative h-[300px] sm:h-[360px] lg:h-[380px] flex items-center justify-center">
      <svg
        viewBox="0 0 640 380"
        className="w-full h-full overflow-visible"
        role="img"
        aria-label="Conceptual SentinelX cyber network topology connecting monitored Ubuntu host, FastAPI pipeline, and AI triage"
      >
        <defs>
          <radialGradient id="sxNetGlowCyan" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#66E6FF" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#66E6FF" stopOpacity="0" />
          </radialGradient>
          <radialGradient id="sxNetGlowViolet" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#9B8CFF" stopOpacity="0.25" />
            <stop offset="100%" stopColor="#9B8CFF" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="sxEdgeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#66E6FF" stopOpacity="0.55" />
            <stop offset="100%" stopColor="#9B8CFF" stopOpacity="0.55" />
          </linearGradient>
        </defs>

        {/* Isometric Perspective Plane */}
        <g stroke="#1E2636" strokeWidth="0.75" opacity="0.65">
          <path
            d="M70 245 L320 125 L570 245 L320 365 Z"
            fill="rgba(17, 23, 34, 0.25)"
          />
          <line x1="132" y1="215" x2="382" y2="335" />
          <line x1="195" y1="185" x2="445" y2="305" />
          <line x1="258" y1="155" x2="508" y2="275" />
          <line x1="132" y1="275" x2="382" y2="155" />
          <line x1="195" y1="305" x2="445" y2="185" />
          <line x1="258" y1="335" x2="508" y2="215" />
        </g>

        {/* Atmospheric Illumination */}
        <circle cx="320" cy="185" r="150" fill="url(#sxNetGlowCyan)" />
        <circle cx="465" cy="155" r="105" fill="url(#sxNetGlowViolet)" />

        {/* Connection Paths */}
        <g fill="none" strokeWidth="1.15">
          <path
            id="sx-net-edge-1"
            d="M135 220 Q225 125 320 160"
            stroke="url(#sxEdgeGrad)"
          />
          <path
            id="sx-net-edge-2"
            d="M320 160 Q415 105 505 170"
            stroke="#9B8CFF"
            strokeOpacity="0.6"
          />
          <path
            id="sx-net-edge-3"
            d="M320 160 L320 280"
            stroke="#66E6FF"
            strokeOpacity="0.45"
          />
          <path
            id="sx-net-edge-4"
            d="M135 220 L320 280"
            stroke="#2D3952"
            strokeOpacity="0.8"
          />
          <path
            id="sx-net-edge-5"
            d="M505 170 L320 280"
            stroke="#2D3952"
            strokeOpacity="0.8"
          />
          <path
            id="sx-net-edge-6"
            d="M215 95 L320 160"
            stroke="#66E6FF"
            strokeOpacity="0.35"
          />
          <path
            id="sx-net-edge-7"
            d="M430 265 L505 170"
            stroke="#FF5364"
            strokeOpacity="0.55"
          />
          <path
            id="sx-net-edge-8"
            d="M215 95 Q340 50 445 92"
            stroke="#9B8CFF"
            strokeOpacity="0.35"
          />
        </g>

        {/* Restrained Telemetry Flow */}
        {!prefersReducedMotion && (
          <>
            <circle r="2.4" fill="#66E6FF">
              <animateMotion dur="4.2s" repeatCount="indefinite">
                <mpath href="#sx-net-edge-1" />
              </animateMotion>
            </circle>
            <circle r="2.4" fill="#9B8CFF">
              <animateMotion dur="5.0s" repeatCount="indefinite">
                <mpath href="#sx-net-edge-2" />
              </animateMotion>
            </circle>
            <circle r="2.2" fill="#FF5364">
              <animateMotion dur="3.4s" repeatCount="indefinite">
                <mpath href="#sx-net-edge-7" />
              </animateMotion>
            </circle>
          </>
        )}

        {/* FastAPI Detection Core */}
        <g transform="translate(320, 160)">
          <circle
            r="16"
            fill="#0B2936"
            stroke="#66E6FF"
            strokeWidth="1.4"
          />
          <circle r="4.5" fill="#66E6FF" />
          <text
            x="0"
            y="-24"
            textAnchor="middle"
            fill="#F4F5FA"
            fontFamily="IBM Plex Mono, monospace"
            fontSize="11"
          >
            fastapi-core
          </text>
        </g>

        {/* Monitored Ubuntu VM Node */}
        <g transform="translate(135, 220)">
          <circle
            r="11"
            fill="#111722"
            stroke="#66E6FF"
            strokeWidth="1.3"
          />
          <circle r="3.2" fill="#66E6FF" />
          <text
            x="0"
            y="26"
            textAnchor="middle"
            fill="#F4F5FA"
            fontFamily="IBM Plex Mono, monospace"
            fontSize="11"
          >
            {primaryHostname}
          </text>
        </g>

        {/* AI Investigation Engine Node */}
        <g transform="translate(505, 170)">
          <circle
            r="12"
            fill="#1E1938"
            stroke="#9B8CFF"
            strokeWidth="1.3"
          />
          <circle r="4" fill="#9B8CFF" />
          <text
            x="0"
            y="-20"
            textAnchor="middle"
            fill="#E5DEFF"
            fontFamily="IBM Plex Mono, monospace"
            fontSize="11"
          >
            ai-triage-engine
          </text>
        </g>

        {/* Flagged SSH / Audit Alert Node */}
        <g transform="translate(430, 265)">
          <circle
            r="11"
            fill="#321018"
            stroke="#FF5364"
            strokeWidth="1.4"
          />
          <circle r="3.5" fill="#FF5364" />
          <text
            x="0"
            y="26"
            textAnchor="middle"
            fill="#FFDAD6"
            fontFamily="IBM Plex Mono, monospace"
            fontSize="11"
          >
            ssh-audit-alert
          </text>
        </g>

        {/* Supporting Collector & Storage Nodes */}
        <g transform="translate(215, 95)">
          <circle r="7" fill="#111722" stroke="#66E6FF" strokeWidth="1" />
          <circle r="2.2" fill="#66E6FF" />
        </g>
        <g transform="translate(445, 92)">
          <circle r="6" fill="#111722" stroke="#9B8CFF" strokeWidth="1" />
          <circle r="2" fill="#9B8CFF" />
        </g>
        <g transform="translate(320, 280)">
          <circle r="8" fill="#111722" stroke="#66E6FF" strokeWidth="1" />
          <circle r="2.5" fill="#66E6FF" />
        </g>
      </svg>
    </div>
  );
}
