"use client";

import L from "leaflet";
import { useEffect, useRef } from "react";

type Meetup = { lat: number; lng: number; title: string; host: string };

export function EventMap({ meetups }: { meetups: Meetup[] }) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!ref.current) return;
    const map = L.map(ref.current).setView([51.5, -0.12], 11);
    for (const meetup of meetups) {
      const marker = L.marker([meetup.lat, meetup.lng]).addTo(map);
      marker.bindPopup(`<b>${meetup.title}</b><br>Hosted by ${meetup.host}`);
    }
    return () => {
      map.remove();
    };
  }, [meetups]);

  return <div ref={ref} className="h-96" />;
}
