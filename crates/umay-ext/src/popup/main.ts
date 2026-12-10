import { mount } from "svelte";
import { detectLang } from "../lib/i18n.ts";
import Popup from "./Popup.svelte";
import "../ui.css";

document.documentElement.lang = detectLang(navigator.language);
mount(Popup, { target: document.getElementById("app")! });
