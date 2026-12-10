import { mount } from "svelte";
import { detectLang } from "../lib/i18n.ts";
import Pair from "./Pair.svelte";
import "../ui.css";

document.documentElement.lang = detectLang(navigator.language);
mount(Pair, { target: document.getElementById("app")! });
