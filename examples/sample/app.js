// Example application bundle for JSGraph analysis (synthetic, no real secrets).
import axios from "axios";
import { Router } from "./router.js";

const API_BASE = "https://api.example.com";
const CONFIG = { env: "prod", debug: false };

// placeholder key (should be flagged as likely placeholder, not a real finding)
const demoKey = "your_api_key_here";
// synthetic Google-style key shape (treated as a potential secret)
const trackingKey = "AIzaSyB1234567890abcdefghijklmnopqrstuvQ";

async function loginUser(username, password) {
  const res = await fetch(`${API_BASE}/api/v2/auth/login`, {
    method: "POST",
    headers: { Authorization: "Bearer abcdef0123456789token" },
    body: JSON.stringify({ username, password }),
  });
  return res.json();
}

const getUserProfile = async (id) => {
  return axios.get(`/api/v2/users/${id}?include=roles`);
};

function renderProfile(html) {
  document.getElementById("profile").innerHTML = html; // DOM XSS sink
}

class Dashboard {
  loadOrders() {
    return fetch("/api/v2/orders?status=all").then((r) => r.json());
  }
}

const socket = new WebSocket("wss://api.example.com/realtime");

function openNext(url) {
  location.href = url; // potential open redirect
}

export { loginUser, getUserProfile, Dashboard };
