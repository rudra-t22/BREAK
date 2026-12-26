"use client";

type Props = { unit: string; value: number; onChange: (value: number) => void };

export function QuantityInput({ unit, value, onChange }: Props) {
  return (
    <label>
      <input type="number" value={value} onChange={(e) => onChange(e.target.valueAsNumber)} />
      {unit}
    </label>
  );
}
