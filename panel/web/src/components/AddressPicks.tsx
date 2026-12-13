// This server's other addresses, one tap away under an address field.
import { useT } from "@/lib/i18n";

export function AddressPicks({
  value,
  addresses,
  disabled,
  onPick,
}: {
  value: string;
  addresses: readonly string[];
  disabled?: boolean;
  onPick: (address: string) => void;
}) {
  const t = useT();
  const others = addresses.filter((ip) => ip !== value).slice(0, 3);
  if (!others.length) return null;
  return (
    <div className="address-picks" role="group" aria-label={t("greUseAddress")}>
      {others.map((ip) => (
        <button
          key={ip}
          type="button"
          dir="ltr"
          disabled={disabled}
          onClick={() => onPick(ip)}
        >
          {ip}
        </button>
      ))}
    </div>
  );
}
