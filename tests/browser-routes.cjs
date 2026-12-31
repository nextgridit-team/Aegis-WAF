"use strict";

// Shared route-interception control for the browser suites.
//
// page.unroute() removes a handler even while it is still awaiting the real
// response. Playwright then continues that request itself, and the handler's
// later route.fulfill() fails with "Route is already handled!". This controller
// tracks the handlers running for one pattern per page. release waits for all
// of them to settle, and rethrows any error a handler raised, before it removes
// the route.

function createRouteControl(page) {
  const routes = new Map();

  const intercept = async (pattern, handler) => {
    if (routes.has(pattern)) {
      throw new Error(`route ${pattern} is already intercepted`);
    }
    const entry = { handler: null, active: new Set(), errors: [] };
    entry.handler = async (route, request) => {
      const invocation = Promise.resolve().then(() => handler(route, request));
      entry.active.add(invocation);
      try {
        await invocation;
      } catch (error) {
        entry.errors.push(error);
        throw error;
      } finally {
        entry.active.delete(invocation);
      }
    };
    await page.route(pattern, entry.handler);
    routes.set(pattern, entry);
  };

  const release = async (pattern) => {
    const entry = routes.get(pattern);
    if (!entry) {
      throw new Error(`route ${pattern} is not intercepted`);
    }
    while (entry.active.size > 0) {
      await Promise.allSettled([...entry.active]);
    }
    // No handler is running now, and page.unroute stops new ones from starting
    // before it awaits anything.
    await page.unroute(pattern, entry.handler);
    routes.delete(pattern);
    if (entry.errors.length > 0) {
      throw entry.errors[0];
    }
  };

  return { intercept, release };
}

module.exports = { createRouteControl };
