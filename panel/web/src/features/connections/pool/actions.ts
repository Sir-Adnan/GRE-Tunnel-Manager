import { createContext } from "react";
import type { Choice } from "./plan";
export const PoolActions = createContext<
  ((choice: Choice) => void) | undefined
>(undefined);
