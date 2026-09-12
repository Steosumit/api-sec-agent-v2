import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";
import "./store"; // side effect: opens the pipeline WebSocket + telemetry polling

createRoot(document.getElementById("root")).render(<App />);
