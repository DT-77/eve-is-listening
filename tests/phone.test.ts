import { describe, expect, it } from "vitest";
import { bytes, catchUp, letters } from "../src/ui/phone";

describe("the string telephone", () => {
  it("tells both listeners about every piece exactly once, also when some have passed already", () => {
    const heard: string[] = [];
    const f = { tapped: 2, arrived: 1, onTap: (i: number) => heard.push(`eve ${i}`), onArrive: (i: number) => heard.push(`ben ${i}`) };
    catchUp(f, 4);
    expect(heard).toEqual(["eve 2", "eve 3", "ben 1", "ben 2", "ben 3"]);
    catchUp(f, 4);
    expect(heard).toHaveLength(5);
  });

  it("ends when nobody is listening", () => {
    const f = { tapped: 0, arrived: 0 };
    catchUp(f, 3);
    expect(f).toEqual({ tapped: 3, arrived: 3 });
  });

  it("cuts letters and bytes into pieces", () => {
    expect(letters("Hi B")).toEqual(["H", "i", " ", "B"]);
    expect(bytes(new Uint8Array([0, 10, 255]))).toEqual(["00", "0a", "ff"]);
  });
});
