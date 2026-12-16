import { route, start } from "./router.js";
import { compare } from "./views/compare.js";
import { evaluation } from "./views/evaluation.js";
import { history } from "./views/history.js";
import { newScan } from "./views/newscan.js";
import { projects } from "./views/projects.js";
import { findingPage, scanDetail } from "./views/scan.js";

route(/^\/$/, projects, "projects");
route(/^\/scans\/new$/, newScan, "new");
route(/^\/scans\/(\d+)$/, scanDetail, "projects");
route(/^\/findings\/(\d+)$/, findingPage, "projects");
route(/^\/compare$/, compare, "compare");
route(/^\/history$/, history, "history");
route(/^\/evaluation$/, evaluation, "evaluation");
start();
