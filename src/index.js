export default {
  async fetch(request, env) {
    // Keep the dashboard locked until security is configured.
    if (env.DASHBOARD_ENABLED !== "true") {
      return new Response(
        "Vicious1vp Command Center - Security setup pending.",
        { status: 503 }
      );
    }

    return new Response("Authentication setup required.", {
      status: 403
    });
  }
};
