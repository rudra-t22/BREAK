"use client";

type Invoice = { number: string; customerName: string; total: string };

export function PrintInvoiceButton({ invoice }: { invoice: Invoice }) {
  function handlePrint() {
    const popup = window.open("", "_blank");
    if (!popup) return;
    popup.document.write(`<h1>Invoice ${invoice.number}</h1><p>${invoice.customerName}</p>`);
    popup.document.close();
    popup.print();
  }

  return <button onClick={handlePrint}>Print</button>;
}
