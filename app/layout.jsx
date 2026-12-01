import "./globals.css";

export const metadata = {
  title: "SMS Sender · Ghana",
  description: "Send SMS to any Ghana number (MTN, Telecel, AirtelTigo) via Sailup.",
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
