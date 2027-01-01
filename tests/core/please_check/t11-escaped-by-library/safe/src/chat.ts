import _ from "lodash";
export function addLine(box: HTMLElement, line: Line) {
  box.insertAdjacentHTML("beforeend", `<div class="line"><b>${_.escape(line.from)}</b> ${_.escape(line.text)}</div>`);
}
