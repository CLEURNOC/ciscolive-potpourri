# Data Centre Switch Port Utilization Dashboard - Splunk Translation Guide

## Overview

This guide provides step-by-step instructions to recreate the "Data Centre Switch Port Utilization" dashboard from Grafana in Splunk Enterprise Security, maintaining the same visual appearance and functionality. This dashboard monitors network interface traffic rates for data center switches.

## Quick Start: Classic Dashboards vs Dashboard Studio

### Which Dashboard Framework Should You Use?

**For this dashboard, we recommend using Classic Dashboards (SimpleXML)**. Here's why:

| Feature | Classic Dashboards | Dashboard Studio |
| ------- | ------------------ | ---------------- |
| **Learning Curve** | Lower - easier for beginners | Steeper - more complex UI |
| **XML Control** | Full access to edit source | Limited XML editing |
| **Time Series Charts** | Well-supported with extensive options | Advanced features but more setup |
| **Metrics Queries** | Native `mstats` support | Requires more configuration |
| **ES Compatibility** | Full compatibility with all ES versions | ES 7.0+ recommended |
| **Migration Path** | Can convert to Studio later | Harder to convert back |
| **Best For** | Operational dashboards, monitoring | Executive dashboards, complex layouts |

### Recommendation for This Project

✅ **Use Classic Dashboards (SimpleXML)** because:

- The dashboard design is straightforward (2x2 grid with time-series panels)
- `mstats` queries work seamlessly with Classic Dashboards
- SimpleXML provides complete control over panel configuration
- Easier to version control (single XML file)
- Better performance for real-time metrics updates
- No need for advanced Studio features (absolute positioning, custom layouts)

### Quick Start Steps

1. **Navigate to Dashboards**

   - From Splunk ES home: Apps → Search & Reporting → Dashboards
   - Or create in a custom app for better organization

2. **Create New Classic Dashboard**

   - Click "Create New Dashboard"
   - Choose "Classic Dashboards" (not Dashboard Studio)
   - Name: "Data Centre Switch Port Utilization"
   - Select "Form" type for time range picker

3. **Add Panels Using UI or XML**

   - **Option A (UI)**: Add panels one by one using "Edit" mode
   - **Option B (XML)**: Click "Edit Source" and paste the complete XML (see Method 2 below)

4. **Verify Data Source**

   - Ensure metrics index "monitoring" exists and contains SNMP data
   - Test with: `| mstats latest(_value) WHERE index="monitoring" | head 10`

5. **Set Permissions**

   - Edit → Permissions → "Shared in App" for team access
   - Assign read/write permissions to SOC and NetOps roles

### When to Consider Dashboard Studio

Use Dashboard Studio instead if you need:

- Pixel-perfect positioning and custom layouts
- Advanced interactivity (drilldowns, dynamic tokens)
- Custom CSS/JavaScript components
- Modern UI with drag-and-drop editing
- Executive-facing dashboards with custom branding

For standard operational monitoring like this switch utilization dashboard, **Classic Dashboards are the better choice**.

## Dashboard Purpose

The dashboard displays real-time network interface utilization for four data center Ethernet switches across two data centers (DC1 and DC2), showing both inbound and outbound traffic rates in bits per second (bps). It helps network administrators monitor bandwidth usage, identify bottlenecks, and track traffic patterns across critical data center infrastructure.

## Data Source

- **Splunk Index**: `monitoring` (metrics index)
- **Original Source**: Prometheus with SNMP metrics
- **Metric Names**:
  - `snmp.ifHCInOctets.counter` (ifHCInOctets)
  - `snmp.ifHCOutOctets.counter` (ifHCOutOctets)
- **Required Dimensions** (tags):

  - `url`: Switch hostname (e.g., `dc1-ethsw-1.ciscolive.network`)
  - `ifDescr`: Interface description (e.g., `Ethernet1/1`)
  - `ifAlias`: Interface alias/label
  - `job`: Source job identifier (e.g., `snmp`)

- **Note**: Metrics indexes use `mstats` command, not regular search

## Dashboard Configuration

### General Settings

- **Title**: Data Centre Switch Port Utilization
- **Time Range**: Last 24 hours
- **Refresh Interval**: 1 minute
- **Theme**: Dark (to match Grafana's transparent panels)
- **Panels**: 4 time-series charts (2x2 layout)

## Panel Layout

The dashboard consists of a logo panel and 4 time-series panels arranged in a 2x2 grid:

```text
Row 0: [Splunk Logo (3 cols)] [Empty space (21 cols)]
Row 1: [DC1-ETHSW-1 (12 cols)] [DC1-ETHSW-2 (12 cols)]
Row 2: [DC2-ETHSW-1 (12 cols)] [DC2-ETHSW-2 (12 cols)]
```

---

## Logo Panel: Splunk Branding

### Logo Panel Configuration

- **Panel Type**: HTML/Text
- **Position**: Top left (width: 3 units, height: 2-3 units)
- **Background**: Transparent
- **Content**: Splunk logo image

### Implementation Options

#### Option 1: Using Splunk's Built-in Logo

Splunk has a built-in logo that can be referenced directly. For dark mode, use a filter to make it white:

```xml
<panel>
  <html>
    <div style="text-align: left; padding: 10px;">
      <img src="/static/app/search/splunk_logo.png" alt="Splunk" style="height: 40px; filter: brightness(0) invert(1);"/>
    </div>
  </html>
</panel>
```

#### Option 2: Using Custom Logo with Base64 Encoding

For a custom-sized Splunk logo, you can use base64 encoding:

```xml
<panel>
  <html>
    <div style="text-align: left; padding: 10px;">
      <img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAASwAAABkCAYAAAA8AQ3AAAA..." 
           alt="Splunk" 
           style="height: 50px; width: auto;"/>
    </div>
  </html>
</panel>
```

#### Option 3: Using External Image URL

If you have the logo hosted on an internal server:

```xml
<panel>
  <html>
    <div style="text-align: left; padding: 10px;">
      <img src="https://your-server.com/images/splunk-logo.png" 
           alt="Splunk" 
           style="height: 50px; max-width: 200px;"/>
    </div>
  </html>
</panel>
```

#### Option 4: Using appserver/static Directory (Recommended)

1. Download the Splunk logo (SVG or PNG format)
2. Place it in: `$SPLUNK_HOME/etc/apps/<your_app>/appserver/static/splunk-logo.png`
3. Reference it in the dashboard:

```xml
<panel>
  <html>
    <div style="text-align: left; padding: 10px;">
      <img src="/static/app/<your_app>/splunk-logo.png" 
           alt="Splunk" 
           style="height: 45px; width: auto;"/>
    </div>
  </html>
</panel>
```

### Logo Styling Options

For better visibility and professional appearance in dark mode:

```html
<div style="text-align: left; padding: 15px; background-color: transparent;">
  <img src="/static/app/search/splunk_logo.png" 
       alt="Splunk" 
       style="height: 50px; 
              width: auto; 
              filter: brightness(0) invert(1);
              opacity: 0.95;"/>
</div>
```

**Dark Mode Styling:**

- `filter: brightness(0) invert(1)` - Makes black logo white
- `filter: invert(1) brightness(1.2)` - Alternative for slightly brighter white

**Light Mode Styling:**

- Remove the filter or use `filter: brightness(1)` for original colors

You can also adjust:

- `height`: Size of the logo (40px-60px recommended)
- `opacity`: Transparency (0.8-1.0 recommended)
- `padding`: Space around the logo

---

## Panel 1: DC1-ETHSW-1 Interface Utilization

### Panel 1 Configuration

- **Panel Type**: Time Series (Line Chart)
- **Title**: DC1-ETHSW-1 Interface Utilization
- **Position**: Top left (width: 12 units, height: 10 units)
- **Background**: Transparent
- **Y-Axis Unit**: bps (bits per second)
- **Display**: Inbound traffic as positive, outbound as negative Y (mirrored)
- **Legend**: Table format with Mean, Last, and Max values
- **Interval**: 2 minute sampling

### Splunk Search Query (Metrics Index)

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out 
    WHERE index="monitoring" 
    AND url="*dc1-ethsw-1*" 
    AND ifDescr="Ethernet*" 
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps=traffic_in*8
| eval traffic_out_bps=traffic_out*8*-1
| eval interface_label=ifDescr." (".ifAlias.")"
| eventstats max(traffic_in_bps) as max_in, max(eval(abs(traffic_out_bps))) as max_out by interface_label
| eval interface_max_traffic=max_in+max_out
| where interface_max_traffic > 0
| sort -interface_max_traffic
| timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
```

### Alternative Query Using Stats

```spl
| mstats latest(snmp.ifHCInOctets.counter) as in_octets latest(snmp.ifHCOutOctets.counter) as out_octets
    WHERE index="monitoring"
    AND url="dc1-ethsw-1.ciscolive.network"
    AND ifDescr="Ethernet*"
    span=2m
    BY ifDescr, ifAlias
| streamstats current=f last(in_octets) as prev_in last(out_octets) as prev_out by ifDescr
| eval traffic_in_bps=((in_octets-prev_in)/120)*8
| eval traffic_out_bps=((out_octets-prev_out)/120)*8*-1
| eval interface_label=ifDescr." (".ifAlias.")"
| where isnotnull(prev_in)
| fields _time interface_label traffic_in_bps traffic_out_bps
```

### Visualization Settings

1. **Visualization Type**: Line Chart (timechart)
2. **Y-Axis**: Format as bits per second (bps)
3. **Line Style**: Smooth line with 10% fill opacity
4. **Colors**: Palette classic (auto-assigned per interface)
5. **Legend**:

   - Position: Right side
   - Format: Table
   - Show statistics: Mean, Last, Max

6. **Null Handling**: Connect null values (spanNulls)
7. **Hide from Legend**: Series with all zero or null values
8. **Transform**: Outbound traffic displayed as negative Y values
9. **Tooltip**: Multi-series, sorted descending

### SPL (Search Processing Language) Details

- Uses `mstats` with `rate()` function to calculate rate of change (equivalent to Prometheus `irate()`)
- `span=2m` creates 2-minute buckets matching Grafana's interval
- Multiplies by 8 to convert octets to bits
- Outbound traffic multiplied by -1 for mirrored display
- Filters interfaces using wildcard pattern `Ethernet*`
- Combines ifDescr and ifAlias for readable labels

---

## Panel 2: DC1-ETHSW-2 Interface Utilization

### Panel 2 Configuration

- **Panel Type**: Time Series (Line Chart)
- **Title**: DC1-ETHSW-2 Interface Utilization
- **Position**: Top right (width: 12 units, height: 10 units)
- **Background**: Transparent
- **Settings**: Same as Panel 1

### Splunk Search Query for Panel 2

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out 
    WHERE index="monitoring" 
    AND url="*dc1-ethsw-2*" 
    AND ifDescr="Ethernet*" 
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps=traffic_in*8
| eval traffic_out_bps=traffic_out*8*-1
| eval interface_label=ifDescr." (".ifAlias.")"
| eventstats max(traffic_in_bps) as max_in, max(eval(abs(traffic_out_bps))) as max_out by interface_label
| eval interface_max_traffic=max_in+max_out
| where interface_max_traffic > 0
| sort -interface_max_traffic
| timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
```

---

## Panel 3: DC2-ETHSW-1 Interface Utilization

### Panel 3 Configuration

- **Panel Type**: Time Series (Line Chart)
- **Title**: DC2-ETHSW-1 Interface Utilization
- **Position**: Bottom left (width: 12 units, height: 10 units)
- **Background**: Transparent
- **Settings**: Same as Panel 1

### Splunk Search Query for Panel 3

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out 
    WHERE index="monitoring" 
    AND url="dc2-ethsw-1.ciscolive.network" 
    AND ifDescr="Ethernet*" 
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps=traffic_in*8
| eval traffic_out_bps=traffic_out*8*-1
| eval interface_label=ifDescr." (".ifAlias.")"
| eventstats max(traffic_in_bps) as max_in, max(eval(abs(traffic_out_bps))) as max_out by interface_label
| eval interface_max_traffic=max_in+max_out
| where interface_max_traffic > 0
| sort -interface_max_traffic
| timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
```

---

## Panel 4: DC2-ETHSW-2 Interface Utilization

### Panel 4 Configuration

- **Panel Type**: Time Series (Line Chart)
- **Title**: DC2-ETHSW-2 Interface Utilization
- **Position**: Bottom right (width: 12 units, height: 10 units)
- **Background**: Transparent
- **Settings**: Same as Panel 1

### Splunk Search Query for Panel 4

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out 
    WHERE index="monitoring" 
    AND url="*dc2-ethsw-2*" 
    AND ifDescr="Ethernet*" 
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps=traffic_in*8
| eval traffic_out_bps=traffic_out*8*-1
| eval interface_label=ifDescr." (".ifAlias.")"
| eventstats max(traffic_in_bps) as max_in, max(eval(abs(traffic_out_bps))) as max_out by interface_label
| eval interface_max_traffic=max_in+max_out
| where interface_max_traffic > 0
| sort -interface_max_traffic
| timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
```

---

## Step-by-Step Creation in Splunk

### Method 1: Using Splunk Web UI

1. **Create New Dashboard**
   - Navigate to: Dashboards → Create New Dashboard
   - Title: "Data Centre Switch Port Utilization"
   - Set as Classic Dashboard (for more layout control)

2. **Add Logo Panel**
   - Click "Add Panel" → "New from Visualization"
   - Select "HTML" or "Text" visualization
   - In the content area, enter the HTML for the logo (see Logo Panel section above)
   - Set width to 3 units, height to 2-3 units
   - Position: Top left corner
   - Set background to transparent
   - Save

3. **Add First Time Series Panel (DC1-ETHSW-1)**
   - Click "Add Panel" → "New from Search"
   - Enter the search query for DC1-ETHSW-1
   - Select "Line Chart" visualization
   - Configure:
     - Y-Axis: Set format to "Bits/s" or custom "bps"
     - Legend: Enable table mode, show Mean/Last/Max
     - Line style: Smooth with opacity
     - Colors: Auto-assign
   - Title: "DC1-ETHSW-1 Interface Utilization"
   - Set panel background to transparent
   - Position: Top left (below logo)
   - Save

4. **Add Second Panel (DC1-ETHSW-2)**
   - Clone the first panel or create new
   - Update url filter to `url="*dc1-ethsw-2*"`
   - Title: "DC1-ETHSW-2 Interface Utilization"
   - Position: Top right
   - Save

5. **Add Third Panel (DC2-ETHSW-1)**
   - Clone panel
   - Update url filter to `url="*dc2-ethsw-1*"`
   - Title: "DC2-ETHSW-1 Interface Utilization"
   - Position: Bottom left
   - Save

6. **Add Fourth Panel (DC2-ETHSW-2)**
   - Clone panel
   - Update url filter to `url="*dc2-ethsw-2*"`
   - Title: "DC2-ETHSW-2 Interface Utilization"
   - Position: Bottom right
   - Save

7. **Configure Dashboard Settings**
   - Edit Dashboard → Settings
   - Time Range Picker: Last 24 hours
   - Auto-refresh: 1 minute
   - Theme: Dark
   - Save

### Method 2: Using Dashboard XML (Advanced)

Create a dashboard using SimpleXML. Here's the complete XML structure:

```xml
<form version="1.1" theme="dark">
  <label>Data Centre Switch Port Utilization</label>
  <description>Network interface utilization for data center switches</description>
  <fieldset submitButton="false" autoRun="true">
    <input type="time" token="time_token">
      <label>Time Range</label>
      <default>
        <earliest>-24h@h</earliest>
        <latest>now</latest>
      </default>
    </input>
  </fieldset>
  
  <!-- Logo Row -->
  <row>
    <panel>
      <html>
        <div style="text-align: left; padding: 15px;">
          <img src="https://www.splunk.com/content/dam/splunk2/en_us/images/icon-library/footer/logo-splunk-corp-rgb-k-web.svg" 
               alt="Splunk" 
               style="height: 50px; width: auto; filter: brightness(0) invert(1); opacity: 0.95;"/>
        </div>
      </html>
    </panel>
  </row>
  
  <!-- Row 1 -->
  <row>
    <!-- DC1-ETHSW-1 -->
    <panel>
      <title>DC1-ETHSW-1 Interface Utilization</title>
      <chart>
        <search>
          <query>
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out 
    WHERE index="monitoring" 
    AND url="*dc1-ethsw-1*" 
    AND ifDescr="Ethernet*" 
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps=traffic_in*8
| eval traffic_out_bps=traffic_out*8*-1
| eval interface_label=ifDescr." (".ifAlias.")"
| eventstats max(traffic_in_bps) as max_in, max(eval(abs(traffic_out_bps))) as max_out by interface_label
| eval interface_max_traffic=max_in+max_out
| where interface_max_traffic > 0
| sort -interface_max_traffic
| timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
          </query>
          <earliest>$time_token.earliest$</earliest>
          <latest>$time_token.latest$</latest>
          <refresh>1m</refresh>
        </search>
        <option name="charting.chart">line</option>
        <option name="charting.axisTitleX.text">Time</option>
        <option name="charting.axisTitleY.text">bps</option>
        <option name="charting.legend.placement">right</option>
        <option name="charting.legend.mode">seriesCompare</option>
        <option name="charting.lineWidth">2</option>
        <option name="charting.chart.showDataLabels">none</option>
        <option name="charting.chart.nullValueMode">connect</option>
        <option name="charting.seriesColors">[0x6ED0E0,0xEF843C,0xEAB839,0x6E6EF0,0x00A8E1,0xEF5350,0x4CAF50,0xFF9800]</option>
      </chart>
    </panel>
    
    <!-- DC1-ETHSW-2 -->
    <panel>
      <title>DC1-ETHSW-2 Interface Utilization</title>
      <chart>
        <search>
          <query>
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out 
    WHERE index="monitoring" 
    AND url="*dc1-ethsw-2*" 
    AND ifDescr="Ethernet*" 
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps=traffic_in*8
| eval traffic_out_bps=traffic_out*8*-1
| eval interface_label=ifDescr." (".ifAlias.")"
| eventstats max(traffic_in_bps) as max_in, max(eval(abs(traffic_out_bps))) as max_out by interface_label
| eval interface_max_traffic=max_in+max_out
| where interface_max_traffic > 0
| sort -interface_max_traffic
| timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
          </query>
          <earliest>$time_token.earliest$</earliest>
          <latest>$time_token.latest$</latest>
          <refresh>1m</refresh>
        </search>
        <option name="charting.chart">line</option>
        <option name="charting.axisTitleX.text">Time</option>
        <option name="charting.axisTitleY.text">bps</option>
        <option name="charting.legend.placement">right</option>
        <option name="charting.legend.mode">seriesCompare</option>
        <option name="charting.lineWidth">2</option>
        <option name="charting.chart.nullValueMode">connect</option>
      </chart>
    </panel>
  </row>
  
  <!-- Row 2 -->
  <row>
    <!-- DC2-ETHSW-1 -->
    <panel>
      <title>DC2-ETHSW-1 Interface Utilization</title>
      <chart>
        <search>
          <query>
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out 
    WHERE index="monitoring" 
    AND url="*dc2-ethsw-1*" 
    AND ifDescr="Ethernet*" 
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps=traffic_in*8
| eval traffic_out_bps=traffic_out*8*-1
| eval interface_label=ifDescr." (".ifAlias.")"
| eventstats max(traffic_in_bps) as max_in, max(eval(abs(traffic_out_bps))) as max_out by interface_label
| eval interface_max_traffic=max_in+max_out
| where interface_max_traffic > 0
| sort -interface_max_traffic
| timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
          </query>
          <earliest>$time_token.earliest$</earliest>
          <latest>$time_token.latest$</latest>
          <refresh>1m</refresh>
        </search>
        <option name="charting.chart">line</option>
        <option name="charting.axisTitleX.text">Time</option>
        <option name="charting.axisTitleY.text">bps</option>
        <option name="charting.legend.placement">right</option>
        <option name="charting.legend.mode">seriesCompare</option>
        <option name="charting.lineWidth">2</option>
        <option name="charting.chart.nullValueMode">connect</option>
      </chart>
    </panel>
    
    <!-- DC2-ETHSW-2 -->
    <panel>
      <title>DC2-ETHSW-2 Interface Utilization</title>
      <chart>
        <search>
          <query>
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out 
    WHERE index="monitoring" 
    AND url="*dc2-ethsw-2*" 
    AND ifDescr="Ethernet*" 
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps=traffic_in*8
| eval traffic_out_bps=traffic_out*8*-1
| eval interface_label=ifDescr." (".ifAlias.")"
| eventstats max(traffic_in_bps) as max_in, max(eval(abs(traffic_out_bps))) as max_out by interface_label
| eval interface_max_traffic=max_in+max_out
| where interface_max_traffic > 0
| sort -interface_max_traffic
| timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
          </query>
          <earliest>$time_token.earliest$</earliest>
          <latest>$time_token.latest$</latest>
          <refresh>1m</refresh>
        </search>
        <option name="charting.chart">line</option>
        <option name="charting.axisTitleX.text">Time</option>
        <option name="charting.axisTitleY.text">bps</option>
        <option name="charting.legend.placement">right</option>
        <option name="charting.legend.mode">seriesCompare</option>
        <option name="charting.lineWidth">2</option>
        <option name="charting.chart.nullValueMode">connect</option>
      </chart>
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

Your SNMP interface metrics need to be indexed in Splunk **as metrics** with the following characteristics:

1. **Index Type**: Metrics index (not events index)
2. **Index Name**: `monitoring`
3. **Metric Names**:
   - `snmp.ifHCInOctets.counter` (ifHCInOctets)
   - `snmp.ifHCOutOctets.counter` (ifHCOutOctets)
4. **Required Dimensions** (tags):

   ```text
   url (string): Switch FQDN
   ifDescr (string): Interface description
   ifAlias (string): Interface alias/label
   job (string): Collection job name
   ```

5. **Metric Value**: Counter values (octets/bytes)
6. **Ingestion Method**: Use Telegraf with SNMP input plugin or custom SNMP collector sending to HEC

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
  "source": "snmp_collector",
  "sourcetype": "snmp:interface:metrics",
  "fields": {
    "metric_name": "snmp.ifHCInOctets.counter",
    "_value": 1234567890,
    "url": "dc1-ethsw-1.ciscolive.network",
    "ifDescr": "Ethernet1/1",
    "ifAlias": "Server-Link-01",
    "job": "snmp"
  }
}
```

**Telegraf SNMP Configuration Example**:

```toml
[[inputs.snmp]]
  agents = ["dc1-ethsw-1.ciscolive.network"]
  version = 2
  community = "public"
  interval = "60s"
  
  [[inputs.snmp.field]]
    name = "snmp.ifHCInOctets.counter"
    oid = "IF-MIB::ifHCInOctets"
    is_tag = false
  
  [[inputs.snmp.field]]
    name = "snmp.ifHCOutOctets.counter"
    oid = "IF-MIB::ifHCOutOctets"
    is_tag = false
  
  [[inputs.snmp.tag]]
    name = "ifDescr"
    oid = "IF-MIB::ifDescr"
  
  [[inputs.snmp.tag]]
    name = "ifAlias"
    oid = "IF-MIB::ifAlias"

[[outputs.http]]
  url = "https://splunk.example.com:8088/services/collector"
  data_format = "splunkmetric"
  splunkmetric_hec_routing = true
  [outputs.http.headers]
    Authorization = "Splunk <HEC_TOKEN>"
    X-Splunk-Request-Channel = "<CHANNEL_ID>"
```

**Important**: Dimensions (url, ifDescr, ifAlias, job) must be included as fields in the metrics event.

---

## Query Optimization Tips

1. **Use Summary Indexing** for large datasets:

   ```spl
   | mstats rate(snmp.ifHCInOctets.counter) rate(snmp.ifHCOutOctets.counter) WHERE index="monitoring" span=2m BY url, ifDescr
   | collect index=summary_monitoring source="interface_utilization"
   ```

2. **Create a Scheduled Search** to pre-compute interface rates:

   - Run every 2 minutes
   - Store results in summary index
   - Dashboard queries reference summary index for faster performance

3. **Add Acceleration** to common searches:

   - Settings → Searches, Reports, and Alerts
   - Enable acceleration for frequently used interface queries

4. **Use Macro for Common Logic**:

   Create a macro `interface_utilization(1)` that takes url as argument:

   ```spl
   | mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out 
       WHERE index="monitoring" 
       AND url="*$url$*" 
       AND ifDescr="Ethernet*" 
       span=2m
       BY ifDescr, ifAlias
   | eval traffic_in_bps=traffic_in*8
   | eval traffic_out_bps=traffic_out*8*-1
   | eval interface_label=ifDescr." (".ifAlias.")"
   | eventstats max(traffic_in_bps) as max_in, max(eval(abs(traffic_out_bps))) as max_out by interface_label
   | eval interface_max_traffic=max_in+max_out
   | where interface_max_traffic > 0
   | sort -interface_max_traffic
   | timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
   ```

   Then use: `` `interface_utilization("dc1-ethsw-1")` ``

---

## Comparison: Grafana vs Splunk

| Feature | Grafana (Original) | Splunk (Translated) |
| ------- | ------------------ | ------------------- |
| Data Source | Prometheus | Splunk metrics index "monitoring" |
| Query Language | PromQL | SPL with `mstats` |
| Panel Types | Time Series | Line Chart |
| Refresh Rate | 1 minute | 1 minute |
| Time Range | Last 24 hours | Last 24 hours |
| Metric Function | `irate()` | `rate()` in mstats |
| Y-Axis Unit | bps (bits per second) | bps (custom format) |
| Legend Stats | Mean, Last, Max | Mean, Last, Max (seriesCompare mode) |
| Negative Y Display | Transform for IN traffic | Multiply OUT by -1 |
| Null Handling | spanNulls: true | nullValueMode: connect |
| Data Structure | Prometheus metrics | Splunk metrics with dimensions |

---

## Troubleshooting

### Issue: No Data Showing

- Verify index is a **metrics index**: `| mstats latest(_value) WHERE index="monitoring" span=1m`
- Check metric names exist: `| mstats values(metric_name) WHERE index="monitoring" span=1m`
- Verify url dimension: `| mstats latest(_value) WHERE index="monitoring" BY url span=1m`
- Check interface filter: Ensure `ifDescr="Ethernet*"` matches your naming convention
- Ensure time range includes data
- Verify index type: Settings → Indexes → check that "monitoring" is type "Metrics"

### Issue: Rate Calculation Incorrect

- Verify span matches sampling interval (should be 2m)
- Check that counter values are monotonically increasing
- Ensure `rate()` function is being used correctly in mstats
- Use `| mstats latest()` instead if rate calculation should be done manually with streamstats

### Issue: Interface Labels Not Showing

- Verify ifDescr and ifAlias dimensions are populated
- Check field extraction: `| mstats latest(_value) WHERE index="monitoring" BY ifDescr, ifAlias span=1m`
- Ensure interface descriptions follow expected naming pattern

### Issue: Negative Y-Axis Not Working

- In Splunk, you need to manually multiply OUT traffic by -1
- Alternatively, use chart overlay or split-axis features
- Consider using separate panels for IN vs OUT if mirroring doesn't work well

### Issue: Chart Performance Slow

- Reduce time range for testing
- Increase span from 2m to 5m or 10m
- Use summary indexing for historical data
- Filter to specific interfaces instead of wildcard `Ethernet*`

---

## Additional Enhancements

### Add Interface Capacity/Utilization Percentage

Calculate percentage of interface capacity being used:

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out
    WHERE index="monitoring" 
    AND url="*dc1-ethsw-1*"
    span=2m
    BY ifDescr, ifAlias, ifSpeed
| eval traffic_in_bps=traffic_in*8
| eval traffic_out_bps=traffic_out*8
| eval capacity_bps=ifSpeed*1000000
| eval util_in_pct=(traffic_in_bps/capacity_bps)*100
| eval util_out_pct=(traffic_out_bps/capacity_bps)*100
| fields _time ifDescr ifAlias util_in_pct util_out_pct
```

### Add Top Talkers Panel

Show interfaces with highest utilization:

```spl
| mstats avg(rate(snmp.ifHCInOctets.counter)) as avg_in avg(rate(snmp.ifHCOutOctets.counter)) as avg_out
    WHERE index="monitoring"
    span=5m
    BY url, ifDescr, ifAlias
| eval avg_total=(avg_in+avg_out)*8
| eval interface=url.":".ifDescr." (".ifAlias.")"
| sort -avg_total
| head 10
| table interface avg_total
```

### Add Alerting for High Utilization

Create correlation search for interfaces exceeding threshold:

```spl
| mstats avg(rate(snmp.ifHCInOctets.counter)) as avg_in avg(rate(snmp.ifHCOutOctets.counter)) as avg_out
    WHERE index="monitoring"
    span=5m
    BY url, ifDescr, ifAlias, ifSpeed
| eval traffic_bps=(avg_in+avg_out)*8
| eval capacity_bps=ifSpeed*1000000
| eval utilization_pct=(traffic_bps/capacity_bps)*100
| where utilization_pct > 80
| eval severity="medium", description="Interface ".ifDescr." on ".url." exceeds 80% utilization: ".round(utilization_pct,2)."%"
```

### Add Interface Error Rate Panel

Monitor interface errors and discards:

```spl
| mstats rate(snmp.ifInErrors.counter) as errors_in rate(snmp.ifOutErrors.counter) as errors_out
    WHERE index="monitoring"
    span=2m
    BY url, ifDescr
| timechart avg(errors_in) as "Errors In" avg(errors_out) as "Errors Out" by ifDescr
```

### Add Drilldown to Interface Details

Enable clicking on a line to see detailed interface stats:

```xml
<drilldown>
  <link target="_blank">
    <![CDATA[
    /app/search/search?q=| mstats latest(snmp.*) WHERE index="monitoring" AND url="$click.name2$" AND ifDescr="$click.name$" BY metric_name
    | table metric_name _value
    ]]>
  </link>
</drilldown>
```

---

## Splunk Enterprise Security (ES) Specific Considerations

### Dashboard Placement

Since you're using Splunk ES, you have several options for where to place this dashboard:

1. **Custom Network Monitoring App** (Recommended)
   - Create a dedicated app for network infrastructure dashboards
   - Organize by data center or device type
   - Navigate to: Apps → Manage Apps → Create app

2. **Within Splunk ES App**

   - Place under Network Security or Infrastructure monitoring
   - Good for correlation with network security events
   - Requires ES admin permissions

3. **Search & Reporting App**

   - Default location for custom dashboards
   - Accessible to all users with appropriate permissions

### Integration with ES Asset Framework

Link network interfaces to ES asset information:

```spl
| mstats latest(_value) WHERE index="monitoring" metric_name="snmp.ifHC*Octets.counter" 
    span=1m
    BY url, ifDescr, ifAlias
| rex field=url "^(?<hostname>[^.]+)"
| lookup asset_lookup_by_str dns as url OUTPUT ip, category, priority, owner
| table url hostname ifDescr ifAlias ip category priority owner
```

This allows you to:

- Correlate interface utilization with asset criticality
- Track bandwidth usage by asset owner or department
- Prioritize troubleshooting based on asset priority
- Identify network segments serving critical assets

### Create Notable Events for Network Issues

Set up correlation searches to create notable events when thresholds are met:

#### Example: Alert on High Interface Utilization

```spl
| mstats avg(rate(interface.traffic.in)) as avg_in avg(rate(interface.traffic.out)) as avg_out
    WHERE index="monitoring"
    span=5m
    BY instance, ifDescr, ifAlias, ifSpeed
| eval traffic_bps=(avg_in+avg_out)*8
| eval capacity_bps=ifSpeed*1000000
| eval utilization_pct=(traffic_bps/capacity_bps)*100
| where utilization_pct > 85
| lookup asset_lookup_by_str dns as url OUTPUT priority
| eval severity=case(
    priority="critical" AND utilization_pct>90, "high",
    priority="critical" OR utilization_pct>95, "medium",
    1=1, "low"
)
| eval description="High interface utilization on ".url." ".ifDescr.": ".round(utilization_pct,2)."%"
| table _time url ifDescr utilization_pct severity description
```

Configure as a correlation search:

- Navigate to: Configure → Content → Content Management
- Create New Correlation Search
- Schedule: Run every 5 minutes
- Trigger: When utilization exceeds 85%
- Create notable event with appropriate severity

#### Example: Alert on Interface Errors

```spl
| mstats sum(rate(snmp.ifInErrors.counter)) as errors_in sum(rate(snmp.ifOutErrors.counter)) as errors_out
    WHERE index="monitoring"
    span=5m
    BY url, ifDescr
| eval total_errors=errors_in+errors_out
| where total_errors > 100
| eval severity="medium", description="High error rate on ".url." ".ifDescr.": ".round(total_errors,0)." errors/sec"
```

### ES Data Model Integration (Optional)

If you want to use ES data models for better performance:

1. **Create a custom data model** for network metrics
2. **Define object hierarchy**: Network > Device > Interface
3. **Accelerate it** for faster searches
4. **Use `tstats` instead of `mstats`** for certain queries

Example with tstats (if you create an accelerated data model):

```spl
| tstats avg(Network.Interface.traffic_in) as avg_in avg(Network.Interface.traffic_out) as avg_out
    WHERE index="monitoring"
    span=2m
    BY Network.Device.url Network.Interface.ifDescr
```

### Risk-Based Alerting (ES 7.0+)

Assign risk scores to devices with performance issues:

```spl
| mstats avg(rate(snmp.ifHCInOctets.counter)) as avg_in avg(rate(snmp.ifHCOutOctets.counter)) as avg_out
    WHERE index="monitoring"
    span=10m
    BY url, ifDescr, ifSpeed
| eval traffic_bps=(avg_in+avg_out)*8
| eval capacity_bps=ifSpeed*1000000
| eval utilization_pct=(traffic_bps/capacity_bps)*100
| where utilization_pct > 90
| lookup asset_lookup_by_str dns as url OUTPUT ip
| eval risk_score=case(
    utilization_pct>98, 50,
    utilization_pct>95, 30,
    utilization_pct>90, 20,
    1=1, 10
)
| eval risk_message="Network interface near capacity: ".url." ".ifDescr." at ".round(utilization_pct,1)."%"
| fields url ip risk_score risk_message
| collect index=risk_index
```

This integrates with ES Risk Analysis dashboards and threat detection.

### Dashboard Permissions in ES

Set appropriate permissions for the dashboard:

1. **Navigate to**: Dashboards → Edit → Permissions
2. **Options**:
   - **Private**: Only you can see it
   - **Shared in App**: All ES users with app access can view
   - **Global**: All Splunk users can view
3. **Recommended**: Share in App with read permissions for Network Operations and SOC teams

### ES Navigation Menu Integration

Add dashboard to ES navigation:

1. Edit `$SPLUNK_HOME/etc/apps/SplunkEnterpriseSecuritySuite/local/nav.xml`
2. Add a new view entry under Infrastructure or Network section:

```xml
<view name="dc_switch_utilization" label="DC Switch Utilization" />
```

Or use the UI:

- Settings → User Interface → Navigation menus
- Select "SplunkEnterpriseSecuritySuite"
- Add new menu item under "Infrastructure" or create new section

### Correlation with Security Events

Link network utilization with security events to identify DDoS or data exfiltration:

```spl
| mstats avg(rate(snmp.ifHCOutOctets.counter)) as avg_out
    WHERE index="monitoring"
    span=5m
    BY url, ifDescr
| eval traffic_mbps=(avg_out*8)/1000000
| where traffic_mbps > 1000
| lookup asset_lookup_by_str dns as url OUTPUT ip
| join type=left ip
    [ search index=notable category="network"
    | stats count as notable_count by src_ip
    | rename src_ip as ip ]
| where isnotnull(notable_count)
| table _time url ifDescr traffic_mbps notable_count
```

This helps identify if high bandwidth usage correlates with security incidents.

### Glass Table Integration (ES 7.1+)

If using ES Glass Tables for executive dashboards, create a summary view:

```spl
| mstats avg(rate(snmp.ifHCInOctets.counter)) as avg_in avg(rate(snmp.ifHCOutOctets.counter)) as avg_out
    WHERE index="monitoring"
    span=1h
    BY url
| eval total_gbps=((avg_in+avg_out)*8)/1000000000
| stats sum(total_gbps) as total_bandwidth by url
| sort -total_bandwidth
| head 10
```

Add this as a KPI panel showing top bandwidth consumers.

### ES Audit Dashboard Integration

Track dashboard usage in ES audit logs:

```spl
index=_audit action="dashboard_view" dashboard="dc_switch_utilization"
| stats count by user, dashboard
| sort -count
```

Helps understand who is using the dashboard and how often.

---

## Maintenance and Updates

1. **Regular Validation**: Schedule weekly checks to ensure SNMP data collection is working
2. **Interface Inventory**: Maintain accurate ifAlias descriptions for better visibility
3. **Capacity Planning**: Review max utilization trends monthly to identify upgrade needs
4. **Performance Monitoring**: Monitor search performance and optimize queries as interface count grows
5. **Threshold Tuning**: Adjust alerting thresholds based on baseline traffic patterns
6. **Version Control**: Keep XML dashboard definitions in version control

---

## Summary

This Splunk dashboard provides the same functionality as the original Grafana dashboard:

- ✅ Real-time network interface utilization monitoring
- ✅ Multi-switch view (4 switches across 2 data centers)
- ✅ Bidirectional traffic visualization (IN and OUT)
- ✅ Bits per second (bps) formatting
- ✅ 2-minute rate calculations matching Prometheus irate()
- ✅ Legend with Mean, Last, and Max statistics
- ✅ Auto-refresh every 1 minute
- ✅ 24-hour time window
- ✅ Transparent panels for modern look
- ✅ Interface descriptions with aliases for clarity

The translation leverages Splunk's powerful SPL query language with `mstats` and rate calculations to recreate the real-time network monitoring capabilities of the original Grafana/Prometheus dashboard while using the "monitoring" metrics index as the data source. The ES-specific features enable correlation with security events and asset management for comprehensive infrastructure monitoring.
