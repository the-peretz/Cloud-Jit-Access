// web/src/test/setup.ts
import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";
import { resetConsoleRoles } from "../mocks/handlers";

afterEach(() => {
  cleanup();
  resetConsoleRoles();
});
