# IPv6 Mostly Dashboard - Splunk Translation Guide

## Overview

This guide provides step-by-step instructions to recreate the "V6 Mostly Dashboard" from Grafana in Splunk, maintaining the same visual appearance and functionality.

## Dashboard Purpose

The dashboard compares DHCP clients that support IPv6 Mostly (DHCP option 108) versus those that do not. IPv6 Mostly clients prefer IPv6 and use CLAT (customer-side translator) to reach IPv4-only sites without leasing an IPv4 address.

## Data Source

- **Splunk Index**: `monitoring` (metrics index)
- **Original Source**: InfluxDB with measurement `dhcp_client`
- **Metric Name**: `dhcp.client.count` (or similar)
- **Required Dimensions** (tags):
  - `client_mac`: Unique MAC address of the client
  - `supports_v6mostly`: Boolean dimension (true/false)
- **Note**: Metrics indexes use `mstats` command, not regular search

## Dashboard Configuration

### General Settings

- **Title**: V6 Mostly Dashboard
- **Time Range**: Last 7 days
- **Refresh Interval**: 10 seconds
- **Theme**: Dark (to match Grafana's transparent panels)

## Panel Layout

The dashboard consists of 3 panels arranged as follows:

```text
Row 1: [Empty] [Text Panel (9 cols)] [Empty]
Row 2: [Empty] [Panel 1 (9 cols)] [Panel 2 (8 cols)]
```

---

## Panel 1: Informational Text Panel

### Panel 1 Configuration

- **Panel Type**: Text/HTML
- **Title**: None (no title)
- **Position**: Top center (width: 8-9 units)
- **Background**: Transparent
- **Content**:

```markdown
## Clients that support IPv6 Mostly will request DHCPv4 option 108.
## If available, those clients will prefer v6 and do CLAT in order
## to reach v4-only sites. They will also not lease an IPv4 address.
```

### Splunk Implementation

1. Add a new panel
2. Select "Text" visualization
3. In the Content section, paste the markdown above
4. Under Format, select "Markdown"
5. Set background to transparent
6. Remove title

---

## Panel 2: Clients Supporting IPv6 Mostly 🥳

### Panel 2 Configuration

- **Panel Type**: Single Value
- **Title**: Number of Clients That Support IPv6 Mostly 🥳
- **Position**: Lower left (width: 9 units, height: 15-16 units)
- **Background**: Transparent
- **Color**: Green (#299c46)
- **Display Mode**: Value with area graph (sparkline)

### Splunk Search Query (Metrics Index)

```spl
| mstats latest(_value) as value WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly span=1h
| search supports_v6mostly=true
| stats dc(client_mac) as count
```

### Alternative Query with Time Series for Sparkline

```spl
| mstats latest(_value) as value WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly, _time span=1h
| search supports_v6mostly=true
| bucket _time span=1h
| stats dc(client_mac) as count by _time
```

### Visualization Settings

1. **Visualization Type**: Single Value
2. **Aggregation**: Maximum
3. **Number Format**: Comma separated
4. **Trend**: Show sparkline (area chart)
5. **Color**:
   - Use custom color: #299c46 (green)
   - Or use color range: Green for all values
6. **Font Size**: Large
7. **Background**: Transparent

### SPL (Search Processing Language) Details

- Uses `mstats` to query metrics index (required for metrics data)
- `latest(_value)` retrieves the most recent metric value per dimension combination
- `dc()` (distinct count) to count unique clients
- `span=1h` groups metrics into 1-hour buckets
- Time filter applied via Splunk's time picker (last 7 days)
- Dimensions (client_mac, supports_v6mostly) act as tags/filters

---

## Panel 3: Clients NOT Supporting IPv6 Mostly 😢

### Panel 3 Configuration

- **Panel Type**: Single Value
- **Title**: Number of Clients That DO NOT Support IPv6 Mostly 😢
- **Position**: Lower right (width: 8 units, height: 16 units)
- **Background**: Transparent
- **Color**: Light Red (#e24d42)
- **Display Mode**: Value with area graph (sparkline)

### Splunk Search Query (Metrics Index) for Panel 3

```spl
| mstats latest(_value) as value WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly span=1h
| search supports_v6mostly=false
| stats dc(client_mac) as count
```

### Alternative Query with Time Series for Sparkline (Panel 3)

```spl
| mstats latest(_value) as value WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly, _time span=1h
| search supports_v6mostly=false
| bucket _time span=1h
| stats dc(client_mac) as count by _time
```

### Panel 3 Visualization Settings

1. **Visualization Type**: Single Value
2. **Aggregation**: Maximum
3. **Number Format**: Comma separated
4. **Trend**: Show sparkline (area chart)
5. **Color**:
   - Use custom color: #e24d42 (light red)
   - Or use color range: Red for all values
6. **Font Size**: Large
7. **Background**: Transparent

---

## Step-by-Step Creation in Splunk

### Method 1: Using Splunk Web UI

1. **Create New Dashboard**
   - Navigate to: Dashboards → Create New Dashboard
   - Title: "V6 Mostly Dashboard"
   - Set as Classic Dashboard (for more layout control)

2. **Add Text Panel**
   - Click "Add Panel" → "New from Visualization"
   - Select "Text" visualization
   - Add the markdown content
   - Edit Source (optional): Switch to HTML/Markdown mode
   - Position: Top center
   - Save

3. **Add First Metric Panel (Supports v6mostly)**
   - Click "Add Panel" → "New from Search"
   - Enter the search query for supported clients
   - Select "Single Value" visualization
   - Configure:
     - Trend: Enable sparkline with area fill
     - Color: Set to green (#299c46)
     - Number format: Add comma separators
   - Title: "Number of Clients That Support IPv6 Mostly 🥳"
   - Set panel background to transparent
   - Position below text panel, left side
   - Save

4. **Add Second Metric Panel (Does NOT support v6mostly)**
   - Click "Add Panel" → "New from Search"
   - Enter the search query for unsupported clients
   - Select "Single Value" visualization
   - Configure:
     - Trend: Enable sparkline with area fill
     - Color: Set to light red (#e24d42)
     - Number format: Add comma separators
   - Title: "Number of Clients That DO NOT Support IPv6 Mostly 😢"
   - Set panel background to transparent
   - Position next to first metric panel, right side
   - Save

5. **Configure Dashboard Settings**
   - Edit Dashboard → Settings
   - Time Range Picker: Last 7 days
   - Auto-refresh: 10 seconds
   - Theme: Dark
   - Save

### Method 2: Using Dashboard XML (Advanced)

Create a dashboard using SimpleXML. Here's the complete XML structure:

```xml
<form version="1.1" theme="dark">
  <label>V6 Mostly Dashboard</label>
  <description>Comparison of DHCP clients supporting IPv6 Mostly</description>
  <fieldset submitButton="false" autoRun="true">
    <input type="time" token="time_token">
      <label>Time Range</label>
      <default>
        <earliest>-7d@h</earliest>
        <latest>now</latest>
      </default>
    </input>
  </fieldset>
  
  <!-- Text Panel -->
  <row>
    <panel>
      <html>
        <h2>Clients that support IPv6 Mostly will request DHCPv4 option 108.</h2>
        <h2>If available, those clients will prefer v6 and do CLAT in order</h2>
        <h2>to reach v4-only sites. They will also not lease an IPv4 address.</h2>
      </html>
    </panel>
  </row>
  
  <!-- Metrics Row -->
  <row>
    <!-- Clients Supporting IPv6 Mostly -->
    <panel>
      <title>Number of Clients That Support IPv6 Mostly 🥳</title>
      <single>
        <search>
          <query>
| mstats latest(_value) as value WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly, _time span=1h
| search supports_v6mostly=true
| bucket _time span=1h
| stats dc(client_mac) as count by _time
          </query>
          <earliest>$time_token.earliest$</earliest>
          <latest>$time_token.latest$</latest>
          <refresh>10s</refresh>
        </search>
        <option name="drilldown">none</option>
        <option name="colorMode">block</option>
        <option name="rangeColors">["0x299c46","0x299c46"]</option>
        <option name="rangeValues">[0]</option>
        <option name="useColors">1</option>
        <option name="underLabel">Supported Clients</option>
        <option name="numberPrecision">0</option>
        <option name="showTrendIndicator">1</option>
        <option name="trendColorInterpretation">standard</option>
        <option name="trendDisplayMode">absolute</option>
        <option name="useThousandSeparators">1</option>
        <option name="showSparkline">1</option>
        <option name="sparklineDisplay">after</option>
      </single>
    </panel>
    
    <!-- Clients NOT Supporting IPv6 Mostly -->
    <panel>
      <title>Number of Clients That DO NOT Support IPv6 Mostly 😢</title>
      <single>
        <search>
          <query>
| mstats latest(_value) as value WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly, _time span=1h
| search supports_v6mostly=false
| bucket _time span=1h
| stats dc(client_mac) as count by _time
          </query>
          <earliest>$time_token.earliest$</earliest>
          <latest>$time_token.latest$</latest>
          <refresh>10s</refresh>
        </search>
        <option name="drilldown">none</option>
        <option name="colorMode">block</option>
        <option name="rangeColors">["0xe24d42","0xe24d42"]</option>
        <option name="rangeValues">[0]</option>
        <option name="useColors">1</option>
        <option name="underLabel">Unsupported Clients</option>
        <option name="numberPrecision">0</option>
        <option name="showTrendIndicator">1</option>
        <option name="trendColorInterpretation">standard</option>
        <option name="trendDisplayMode">absolute</option>
        <option name="useThousandSeparators">1</option>
        <option name="showSparkline">1</option>
        <option name="sparklineDisplay">after</option>
      </single>
    </panel>
  </row>
</form>
```

To use this XML:

1. Navigate to: Settings → User Interface → Dashboards
2. Create New Dashboard
3. Choose "Edit Source"
4. Replace content with the XML above
5. Save

---

## Data Ingestion Notes

### Ensuring Data is Available in Splunk

Your DHCP client data needs to be indexed in Splunk **as metrics** with the following characteristics:

1. **Index Type**: Metrics index (not events index)
2. **Index Name**: `monitoring`
3. **Metric Name**: `dhcp.client.count` or `dhcp.client.info`
4. **Required Dimensions** (tags):

   ```text
   client_mac (string)
   supports_v6mostly (boolean: true/false)
   ```

5. **Metric Value**: Can be 1 (for counting) or any relevant value
6. **Ingestion Method**: Use HTTP Event Collector (HEC) with metrics endpoint or Telegraf/collectd

### Metrics Index Configuration

Create a metrics index if it doesn't exist:

```text
Settings → Indexes → New Index
- Index Name: monitoring
- Index Data Type: Metrics
```

### Data Format Examples

**HEC Metrics Format (JSON)**:

```json
{
  "time": 1734523800,
  "event": "metric",
  "source": "dhcp_monitor",
  "sourcetype": "dhcp:metrics",
  "fields": {
    "metric_name": "dhcp.client.count",
    "_value": 1,
    "client_mac": "00:11:22:33:44:55",
    "supports_v6mostly": "true"
  }
}
```

**Telegraf InfluxDB Format (for migration)**:

```text
dhcp_client,client_mac=00:11:22:33:44:55,supports_v6mostly=true count=1 1734523800000000000
```

**Important**: Dimensions (client_mac, supports_v6mostly) must be included as fields in the metrics event, not extracted from raw text.

---

## Query Optimization Tips

1. **Use Summary Indexing** for large datasets:

   ```spl
   | collect index=summary_monitoring source="v6mostly_summary"
   ```

2. **Create a Scheduled Search** to pre-compute metrics:
   - Run every 10 minutes
   - Store results in summary index
   - Dashboard queries become faster

3. **Add Acceleration** to common searches:
   - Settings → Searches, Reports, and Alerts
   - Enable acceleration for frequently used searches

---

## Comparison: Grafana vs Splunk

| Feature | Grafana (Original) | Splunk (Translated) |
| ------- | ------------------ | ------------------- |
| Data Source | InfluxDB | Splunk metrics index "monitoring" |
| Query Language | InfluxQL | SPL with `mstats` |
| Panel Types | Stat, Text | Single Value, HTML/Text |
| Refresh Rate | 10 seconds | 10 seconds |
| Time Range | Last 7 days | Last 7 days |
| Sparkline | Area graph | Area graph (sparkline) |
| Color Themes | Green, Light Red | #299c46 (green), #e24d42 (red) |
| Distinct Count | InfluxDB `count(distinct(...))` | Splunk `dc()` after `mstats` |
| Data Structure | Measurements & fields | Metrics with dimensions |

---

## Troubleshooting

### Issue: No Data Showing

- Verify index is a **metrics index**: `| mstats latest(_value) WHERE index="monitoring"`
- Check metric name exists: `| mstats values(metric_name) WHERE index="monitoring"`
- Check dimensions are correct: `| mstats latest(_value) WHERE index="monitoring" BY client_mac, supports_v6mostly`
- Ensure time range includes data
- Verify index type: Settings → Indexes → check that "monitoring" is type "Metrics"

### Issue: Duplicate Counts

- Ensure `dedup` is working correctly
- Check if `client_mac` field has consistent formatting
- Normalize MAC addresses if needed:

  ```spl
  | eval client_mac=lower(replace(client_mac, "-", ":"))
  ```

### Issue: Sparkline Not Showing

- Use time-series query with `timechart`
- Ensure sufficient data points exist in time range
- Reduce bucket span if needed: `bucket _time span=30m`

### Issue: Colors Not Applying

- Verify hex colors in panel options
- Check if using correct color mode (block vs value)
- Ensure range values are configured

---

## Additional Enhancements

### Add Percentage Panel

Calculate percentage of clients supporting IPv6 Mostly:

```spl
| mstats latest(_value) WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly span=1h
| stats 
    dc(eval(if(supports_v6mostly="true", client_mac, null()))) as supported,
    dc(client_mac) as total
| eval percentage=round((supported/total)*100, 2)
| fields percentage
```

### Add Trend Over Time Panel

Show adoption trend as a line chart:

```spl
| mstats latest(_value) WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly, _time span=1d
| stats 
    dc(eval(if(supports_v6mostly="true", client_mac, null()))) as supported,
    dc(eval(if(supports_v6mostly="false", client_mac, null()))) as unsupported
    by _time
| eval total=supported+unsupported
| eval support_percentage=(supported/total)*100
```

### Add Drilldown Capability

Enable clicking on metrics to see detailed client list:

```spl
<drilldown>
  <link target="_blank">
    <![CDATA[
    /app/search/search?q=| mstats latest(_value) WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly
    | search supports_v6mostly=$click.value$
    | table client_mac supports_v6mostly
    ]]>
  </link>
</drilldown>
```

---

## Maintenance and Updates

1. **Regular Validation**: Schedule weekly checks to ensure data freshness
2. **Performance Monitoring**: Monitor search performance and optimize queries
3. **User Feedback**: Collect feedback on dashboard usability
4. **Version Control**: Keep XML dashboard definitions in version control

---

## Splunk Enterprise Security (ES) Specific Considerations

### Dashboard Placement

Since you're using Splunk ES, you have several options for where to place this dashboard:

1. **Custom App** (Recommended)
   - Create a dedicated app for network monitoring dashboards
   - Keeps network metrics separate from security operations
   - Navigate to: Apps → Manage Apps → Create app

2. **Within Splunk ES App**
   - Place in the ES app under a custom navigation menu
   - Good for correlation with security events
   - Requires ES admin permissions

3. **Search & Reporting App**
   - Default location for custom dashboards
   - Accessible to all users with appropriate permissions

### Integration with ES Asset Framework

Link DHCP client data to ES asset information:

```spl
| mstats latest(_value) WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly span=1h
| search supports_v6mostly=true
| stats dc(client_mac) as count
| lookup asset_lookup_by_str mac as client_mac OUTPUT ip, dns, nt_host, category, priority
| stats count by category, priority
```

This allows you to:

- Correlate IPv6 Mostly support with asset criticality
- Track support by asset category (server, workstation, mobile, etc.)
- Prioritize rollout based on asset priority

### Create Notable Events for Monitoring

Set up correlation searches to create notable events when thresholds are met:

#### Example: Alert when IPv6 Mostly adoption is low

```spl
| mstats latest(_value) WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly span=1h
| stats 
    dc(eval(if(supports_v6mostly="true", client_mac, null()))) as supported,
    dc(client_mac) as total
| eval percentage=(supported/total)*100
| where percentage < 50
| eval severity="medium", description="IPv6 Mostly adoption below 50%: ".round(percentage,2)."%"
```

Configure as a correlation search:

- Navigate to: Configure → Content → Content Management
- Create New Correlation Search
- Schedule: Run every hour
- Create notable event when condition is met

### ES Data Model Integration (Optional)

If you want to use ES data models for better performance:

1. **Create a custom data model** for network metrics
2. **Accelerate it** for faster searches
3. **Use `tstats` instead of `mstats`** for certain queries

Example with tstats (if you create an accelerated data model):

```spl
| tstats dc(Network_Metrics.client_mac) as count WHERE index="monitoring" Network_Metrics.supports_v6mostly=true BY _time span=1h
```

### Risk-Based Alerting (ES 7.0+)

Assign risk scores to assets that don't support IPv6 Mostly:

```spl
| mstats latest(_value) WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly span=1h
| search supports_v6mostly=false
| lookup asset_lookup_by_str mac as client_mac OUTPUT ip, nt_host
| eval risk_score=10, risk_message="Device does not support IPv6 Mostly"
| collect index=risk_index
```

This integrates with ES Risk Analysis dashboards.

### Dashboard Permissions in ES

Set appropriate permissions for the dashboard:

1. **Navigate to**: Dashboards → Edit → Permissions
2. **Options**:
   - **Private**: Only you can see it
   - **Shared in App**: All ES users with app access can view
   - **Global**: All Splunk users can view
3. **Recommended**: Share in App with read permissions for SOC team

### ES Navigation Menu Integration

Add dashboard to ES navigation:

1. Edit `$SPLUNK_HOME/etc/apps/SplunkEnterpriseSecuritySuite/local/nav.xml`
2. Add a new view entry:

```xml
<view name="v6_mostly_dashboard" label="IPv6 Mostly Metrics" />
```

Or use the UI:

- Settings → User Interface → Navigation menus
- Select "SplunkEnterpriseSecuritySuite"
- Add new menu item

### Glass Table Integration (ES 7.1+)

If using ES Glass Tables for executive dashboards:

1. Create the dashboard in Dashboard Studio (modern format)
2. Add to Glass Table collection
3. Configure refresh rates and drill-downs
4. Present alongside other KPIs

### Correlation with Security Events

Link IPv6 Mostly metrics with security events:

```spl
| mstats latest(_value) WHERE index="monitoring" AND metric_name="dhcp.client.*" BY client_mac, supports_v6mostly
| lookup asset_lookup_by_str mac as client_mac OUTPUT ip
| join type=left ip 
    [ search index=notable 
    | stats count by src_ip 
    | rename src_ip as ip ]
| table client_mac ip supports_v6mostly count
```

This shows which clients (with/without IPv6 Mostly support) have security notables.

### ES Audit Dashboard Integration

Track dashboard usage in ES audit logs:

```spl
index=_audit action="dashboard_view" dashboard="v6_mostly_dashboard"
| stats count by user, dashboard
| sort - count
```

Helps understand who is using the dashboard and how often.

---

## Summary

This Splunk dashboard provides the same functionality as the original Grafana dashboard:

- ✅ Visual comparison of IPv6 Mostly support
- ✅ Real-time metrics with auto-refresh
- ✅ Distinct client counting
- ✅ Area sparklines for trend visualization
- ✅ Color-coded metrics (green for good, red for needs improvement)
- ✅ Informational context about IPv6 Mostly

The translation leverages Splunk's powerful SPL query language and Single Value visualizations to recreate the clean, modern look of the original Grafana dashboard while using the "monitoring" metrics index as the data source.
