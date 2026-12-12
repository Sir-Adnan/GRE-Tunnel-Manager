import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export type OptionTag = {
  text: string;
  /** recommended: the suggested choice; measured: backed by a test; warning: needs attention first. */
  tone?: "recommended" | "measured" | "warning";
};

export type OptionCard<T extends string> = {
  id: T;
  icon?: ReactNode;
  /** A short value at the end of the head, read left to right: 1430, TCP, WSS mux. */
  value?: string;
  title: ReactNode;
  help?: ReactNode;
  tags?: OptionTag[];
  disabled?: boolean;
};

/**
 * The one card picker of the panel: MTU presets, engines, connection presets,
 * transports and wizard scenarios all look and behave the same. It is a native
 * radio group, so arrow keys move between cards and screen readers announce
 * the choice. Columns shrink with the space the picker gets, not the window.
 */
export function OptionCards<T extends string>({
  name,
  label,
  value,
  options,
  onChange,
  columns = 4,
  disabled,
  className,
}: {
  /** The radio group's name, unique on the page. */
  name: string;
  label: string;
  /** Nothing is marked when the value matches no card (a custom value). */
  value: T | undefined;
  options: OptionCard<T>[];
  onChange: (next: T) => void;
  columns?: 1 | 2 | 3 | 4;
  disabled?: boolean;
  className?: string;
}) {
  return (
    <div className={cn("option-picker", className)}>
      <div
        className="option-cards"
        data-columns={columns}
        role="radiogroup"
        aria-label={label}
      >
        {options.map((option) => {
          const off = disabled || option.disabled;
          return (
            <label
              key={option.id}
              className="option-card"
              data-option={option.id}
              data-checked={value === option.id || undefined}
              data-disabled={off || undefined}
            >
              <input
                type="radio"
                name={name}
                value={option.id}
                className="sr-only"
                checked={value === option.id}
                disabled={off}
                onChange={() => onChange(option.id)}
              />
              {(option.icon || option.value) && (
                <span className="option-card-head">
                  {option.icon && (
                    <span className="option-card-icon" aria-hidden>
                      {option.icon}
                    </span>
                  )}
                  {option.value && (
                    <bdi dir="ltr" className="option-card-value">
                      {option.value}
                    </bdi>
                  )}
                </span>
              )}
              <span className="option-card-title">
                <span>{option.title}</span>
                {option.tags?.map((tag) => (
                  <span
                    key={tag.text}
                    className="option-card-tag"
                    data-tone={tag.tone}
                  >
                    {tag.text}
                  </span>
                ))}
              </span>
              {option.help && (
                <span className="option-card-help">{option.help}</span>
              )}
            </label>
          );
        })}
      </div>
    </div>
  );
}
