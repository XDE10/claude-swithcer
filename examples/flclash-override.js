function main(config) {
  const approvedNode = "AIS-Approved-IP";
  const listeners = Array.isArray(config.listeners) ? config.listeners : [];
  config.listeners = listeners.filter(listener => listener && listener.name !== "ai-switcher-lite-in");
  config.listeners.push({
    name: "ai-switcher-lite-in",
    type: "mixed",
    listen: "127.0.0.1",
    port: 17892,
    udp: false,
    proxy: approvedNode
  });
  return config;
}
