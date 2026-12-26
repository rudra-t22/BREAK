"use client";

import * as d3 from "d3";
import { useEffect, useRef } from "react";

type Point = { username: string; posts: number };

export function ActivityChart({ data }: { data: Point[] }) {
  const ref = useRef<SVGSVGElement>(null);

  useEffect(() => {
    const tooltip = d3.select("body").append("div").attr("class", "tooltip");
    d3.select(ref.current)
      .selectAll("circle")
      .data(data)
      .join("circle")
      .attr("cx", (_, i) => i * 24)
      .attr("cy", (d) => 200 - d.posts)
      .attr("r", 5)
      .on("mouseover", (_event, d) => {
        tooltip.html(`<strong>${d.username}</strong><br/>${d.posts} posts`);
      });
    return () => {
      tooltip.remove();
    };
  }, [data]);

  return <svg ref={ref} width={600} height={220} />;
}
