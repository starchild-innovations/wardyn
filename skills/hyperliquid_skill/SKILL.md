# hyperliquid_skill

Trade on Hyperliquid DEX -- spot and perpetual futures.

## Actions

| Action | Description | Required Params |
|--------|-------------|----------------|
| `place_order` | Place a limit or market order | `symbol`, `side`, `size` |
| `cancel_order` | Cancel a specific order | `symbol`, `order_id` |
| `cancel_all` | Cancel all open orders, or only those of `symbol` | none |
| `positions` | Get open perpetual positions | none |
| `balances` | Get spot + perp account balances | none |
| `open_orders` | List all open orders | none |
| `order_status` | Check status of a specific order | `order_id` |
| `markets` | List available perp and spot markets | none |
| `prices` | Get all current mid prices | none |
| `set_leverage` | Set leverage for a perp market | `symbol`, `leverage` |
| `transfer` | Transfer USDC between spot and perp | `amount`, `direction` |

## Order Placement Examples

### Market buy 0.01 BTC perpetual
```json
{ "action": "place_order", "symbol": "BTC", "side": "buy", "size": 0.01, "order_type": "market" }
```

A market order is sent as an immediate-or-cancel order at most 0.5% past the current price, so in a fast market only part of it,
or none, may fill. To close a position, send the opposite `side`, the position's size and `"reduce_only": true`.

### Limit sell 1 ETH perpetual at $3500
```json
{ "action": "place_order", "symbol": "ETH", "side": "sell", "size": 1, "price": 3500, "order_type": "limit" }
```

### Spot buy 100 HYPE
```json
{ "action": "place_order", "symbol": "HYPE", "side": "buy", "size": 100, "order_type": "market", "market_type": "spot" }
```

### Stop loss on BTC at $60,000
```json
{ "action": "place_order", "symbol": "BTC", "side": "sell", "size": 0.01, "trigger_price": 60000, "tp_sl": "sl" }
```
Once BTC reaches $60,000 this sells at the market price, but not below $54,000: without `price`, the limit is 10% past
`trigger_price` (below it for a sell, above it for a buy), the slippage Hyperliquid documents for its own market stops. In a faster fall
than that the order may not fill. Send `price` to set your own limit; one better than the trigger price may never fill.

The reply to `place_order` gives the order `type` (`market`, `limit`, `stop_loss` or `take_profit`), its `triggerPrice` if it
has one, the `requestedSize`, and the `filledSize` once something was filled. `status` is `filled`, `partially_filled` (with the
`unfilledSize`), `resting` (an open limit order) or `waiting_for_trigger` (a stop loss or take profit that has not traded yet).
Tell the user the filled size, not only that the order was filled.

If the connection fails while an order or cancel is being sent, the reply says it is not known whether it went through.
Check `open_orders` and `positions` before sending it again.

### Cancel every open BTC perpetual order
```json
{ "action": "cancel_all", "symbol": "BTC" }
```
This includes stop losses and take profits on that symbol; the reply lists each cancelled order and says how many other orders stay open.
For a spot token, add `"market_type": "spot"`. Without `symbol` it cancels every order in every market. A symbol the exchange does not
have cancels nothing.

### Set 10x isolated leverage on SOL
```json
{ "action": "set_leverage", "symbol": "SOL", "leverage": 10, "margin_mode": "isolated" }
```

## Secrets Required

| Key | Description |
|-----|-------------|
| `HYPERLIQUID_PRIVATE_KEY` | Ethereum private key for the trading wallet |
| `HYPERLIQUID_WALLET_ADDRESS` | (Optional) Master wallet address if using API agent wallet |

Set via: Setup page > Skill Secrets > hyperliquid_skill

## Parameters

| Param | Type | Description |
|-------|------|-------------|
| `action` | string | Required. One of the actions above. |
| `symbol` | string | Trading symbol: BTC, ETH, SOL, etc., in any letter case. Means the perp unless `market_type` is spot. The names in `open_orders` and `positions` (`BTC-PERP`, `HYPE-SPOT`) work too. An unknown name is refused and nothing is sent. |
| `side` | string | buy or sell (any letter case; long and short mean the same). Any other value is refused and nothing is sent. |
| `size` | number | Order size in base asset units |
| `price` | number | Limit price. Required for limit orders: without it the order is refused and nothing is sent. For a stop loss or take profit it is optional: the worst price the triggered order may fill at (default: 10% past `trigger_price`). |
| `order_type` | string | limit (default) or market, in any letter case. Any other value is refused. |
| `tif` | string | Gtc, Ioc, or Alo, for limit orders. Market orders are always Ioc. |
| `reduce_only` | boolean | Reduce-only order (default: false; a stop loss or take profit always is one) |
| `market_type` | string | perp (default) or spot, in any letter case. Any other value is refused. |
| `trigger_price` | number | Trigger price for SL/TP. Must be sent together with `tp_sl`; one without the other is refused and nothing is sent. |
| `tp_sl` | string | tp (take profit) or sl (stop loss). Must be sent together with `trigger_price`. |
| `order_id` | number | Order ID for cancel/status |
| `leverage` | number | Leverage multiplier, a whole number up to the asset's maximum (see `markets`) |
| `margin_mode` | string | cross (default) or isolated |
| `amount` | number | USDC amount for transfers, at most 6 decimals |
| `direction` | string | spot_to_perp or perp_to_spot |
| `wallet_address` | string | Override wallet for info queries |

## Rate Limits

Hyperliquid uses a token bucket: 100 tokens max, 10 tokens/second refill. The SDK handles rate limit waits automatically.
