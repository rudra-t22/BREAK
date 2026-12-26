"use client";

import mapboxgl from "mapbox-gl";
import { useEffect, useRef } from "react";

type Member = { id: string; nickname: string; lng: number; lat: number };

export function MemberMap({ members }: { members: Member[] }) {
  const container = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const map = new mapboxgl.Map({ container: container.current!, center: [10, 50], zoom: 4 });
    for (const member of members) {
      const heading = document.createElement("h3");
      heading.textContent = member.nickname;
      const popup = new mapboxgl.Popup().setDOMContent(heading);
      new mapboxgl.Marker().setLngLat([member.lng, member.lat]).setPopup(popup).addTo(map);
    }
    return () => map.remove();
  }, [members]);

  return <div ref={container} className="h-96" />;
}
