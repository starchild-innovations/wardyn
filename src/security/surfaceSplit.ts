import { Router } from "express";
import type { Request, Response, NextFunction } from "express";

const ADMIN_ONLY = ["/api", "/ui", "/chat", "/canvas", "/output", "/uploads", "/login"];
const PUBLIC_ONLY = ["/webhook"];

/**
 * With ADMIN_PORT set: the admin paths answer only on that port, and the
 * webhooks only on the public one.
 *
 * The paths are matched by Express itself, exactly as it matches the routes
 * they protect. A comparison of our own missed spellings that Express accepts
 * ("/API/setup/status", "/LOGIN").
 */
export function surfaceSplit(adminPort: number): Router {
  const router = Router();
  const only = (admin: boolean) => (req: Request, res: Response, next: NextFunction) => {
    if (((req.socket as any).localPort === adminPort) === admin) return next();
    res.status(404).json({ ok: false, error: "not found" });
  };
  router.use(ADMIN_ONLY, only(true));
  router.use(PUBLIC_ONLY, only(false));
  return router;
}
