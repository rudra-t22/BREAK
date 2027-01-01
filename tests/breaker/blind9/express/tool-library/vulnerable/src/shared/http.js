export class HttpProblem extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export const wrap = (handler) => (req, res, next) => handler(req, res, next).catch(next);
