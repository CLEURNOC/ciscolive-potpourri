# AGENTS.md: Converting Grafana Dashboards to Splunk

## Purpose

This document provides step-by-step instructions for converting Grafana dashboards (using Prometheus as a data source) to Splunk Enterprise dashboards that AS CLOSELY AS POSSIBLE match the visual appearance and functionality of the original Grafana dashboard.

## Target Audience

This guide is designed for LLM agents tasked with converting Grafana dashboards to Splunk Enterprise or Splunk Enterprise Security (ES).

## Prerequisites

Before starting the conversion, verify:

1. **Access to the source Grafana dashboard**: You need either JSON export or screenshots of all panels
2. **Splunk environment information**:
   - Splunk version (Classic Dashboards work for all versions)
   - Index name where metrics are stored (typically a metrics index)
   - Index type: Metrics index (not events index)
3. **Data availability**: Confirm the metrics are already ingested into Splunk
4. **Metric naming conventions**: Understand how metric names and dimensions map from Prometheus to Splunk

## Markdown Best Practices for Generated Documents

**IMPORTANT**: When generating documentation using this guide, follow these markdown formatting rules to ensure valid, readable markdown:

### Code in Tables

1. **Inline code in table cells**: Use backticks normally - pipes inside code blocks in tables are automatically handled
   - ✅ CORRECT: `` `| mstats latest(_value)` ``
   - ❌ WRONG: `` `\| mstats latest(_value)` `` (don't escape in code)

2. **Multi-line code blocks**: Never put code blocks inside table cells. Use separate code blocks outside tables.

### XML and Code Block Formatting

1. **Use proper code fencing**: Always specify the language for syntax highlighting (required for markdown linters)
   - Use `spl` for Splunk SPL queries
   - Use `xml` for XML/SimpleXML code
   - Use `text` for plain text examples
   - Use `bash` or `shell` for shell commands
   - NEVER use bare ` ``` ` without a language identifier

2. **Escape XML in inline code**: When showing XML tags inline, use backticks: `<option>`

3. **SPL queries in code blocks**: Always use triple backticks with `spl` language tag

### Table Formatting

1. **Consistent column alignment**: Ensure pipes align vertically
2. **Header separators**: Use at least 3 dashes per column: `| --- | --- |`
3. **No trailing pipes**: Optional but be consistent
4. **Escape literal pipes**: Only in regular text cells (not code), use `\|`

### Heading Hierarchy

1. **Single H1**: Only one `#` heading per document (the title)
2. **Sequential levels**: Don't skip levels (no H4 without H3)
3. **Descriptive headings**: Use clear, action-oriented headings

### Lists and Spacing

1. **Blank lines**: Always add blank line before and after:
   - Code blocks (required: blank line after closing ` ``` `)
   - Tables
   - Lists
   - Headings (except between consecutive headings)

2. **List indentation**: Use 2-3 spaces for nested lists

3. **Ordered lists**: Use `1.` for all items (auto-numbering) or sequential numbers

4. **Code block spacing**: Code blocks MUST be surrounded by blank lines (MD031 rule)
   - Exception: Horizontal rules (`---`) can immediately follow closing fences

### Special Characters

1. **Backticks in code**: Use double backticks to show backticks: `` ` ``
2. **Dollar signs**: In SPL, use `$token$` without escaping in code blocks
3. **Asterisks**: Escape with `\*` only in regular text if not for emphasis

### Links and References

1. **Internal links**: Use relative paths: `[text](../path/file.md)`
2. **Section links**: Use lowercase with hyphens: `[link](#section-name)`
3. **URL encoding**: Encode spaces as `%20` in URLs

### Common Mistakes to Avoid

❌ **DON'T**:
- Put code blocks inside tables
- Use HTML when markdown works (`<br>` vs blank line)
- Escape characters inside code blocks (`` `\|` ``)
- Skip heading levels (H2 → H4)
- Forget blank lines around blocks
- Use bare code fences without language identifiers (` ``` ` alone)

✅ **DO**:
- Use code fences with language tags (` ```spl `, ` ```xml `, ` ```text `)
- Test tables render correctly
- Keep inline code concise
- Use consistent list markers
- Add blank lines for readability
- Always specify a language for code blocks (required by markdown linters)

## High-Level Conversion Process

```text
Step 1: Analyze Source Dashboard
Step 2: Verify Data Availability
Step 3: Map Queries (PromQL → SPL)
Step 4: Choose Dashboard Framework
Step 5: Create Dashboard Structure
Step 6: Build Each Panel
Step 7: Configure Visualizations
Step 8: Test and Validate
Step 9: Optimize Performance
Step 10: Document Differences
```

- --

## Step 1: Analyze the Source Grafana Dashboard

### 1.1 Extract Dashboard Metadata

Gather the following information from the Grafana dashboard:

- **Dashboard title**: Exact name
- **Time range**: Default time window (e.g., Last 24h, Last 7d)
- **Refresh rate**: Auto-refresh interval (e.g., 1m, 5m, none)
- **Variables/templating**: Any dashboard variables or dropdowns
- **Number of panels**: Count all visualization panels
- **Panel arrangement**: Note the grid layout (rows and columns)

**Example output:**

```text
Dashboard: Data Centre Switch Port Utilization
Time Range: Last 24 hours
Refresh: 1 minute
Variables: None
Total Panels: 4 (plus 1 logo panel)
Layout: 2x2 grid
Theme: Dark mode
```

### 1.2 Document Each Panel

For EACH panel in the dashboard, record:

1. **Panel type**:
   - Time series (line/area chart)
   - Gauge
   - Stat (single value)
   - Table
   - Bar chart/histogram
   - Heatmap
   - Other

2. **Panel title**: Exact title text

3. **Panel position**: Row and column in the grid

4. **Panel size**: Width and height (in grid units)

5. **Data source**: Verify it's Prometheus (or other)

6. **Query/queries**: Extract ALL PromQL queries used

7. **Visualization settings**:
   - Chart type (line, area, bars)
   - Line width and style
   - Fill opacity
   - Stacking mode (none, normal, percent)
   - Color scheme/palette
   - Y-axis settings (unit, min, max, scale)
   - X-axis settings
   - Legend position and format
   - Legend statistics shown (min, max, mean, last, current)
   - Null value handling (connect, null, zero)
   - Tooltip settings

8. **Transformations**: Any data transformations applied
   - Rename by regex
   - Filter by value
   - Calculate fields
   - Merge/join
   - Convert field type

9. **Thresholds/alerts**: Any threshold lines or alert rules

10. **Special features**:
    - Annotations
    - Links/drilldowns
    - Overrides (per-series customization)

**Example panel documentation:**

```text
Panel 1:
- Type: Time Series (Line Chart)
- Title: "DC1-ETHSW-1 Interface Utilization"
- Position: Row 1, Column 1
- Size: 12 units wide, 10 units tall
- Data source: Prometheus
- Query 1: rate(ifHCInOctets{url=~".*dc1-ethsw-1.*", ifDescr=~"Ethernet.*"}[2m]) * 8
- Query 2: rate(ifHCOutOctets{url=~".*dc1-ethsw-1.*", ifDescr=~"Ethernet.*"}[2m]) * 8 * -1
- Visualization:
  - Line chart with 2px lines
  - Fill opacity: 10%
  - Color scheme: Classic palette
  - Y-axis: bits/s (bps) format
  - Y-axis: Zero-centered (allows negative values)
  - Legend: Right side, table mode
  - Legend stats: Mean, Last, Max
  - Null handling: Connect nulls
  - Labels: {{ifDescr}} ({{ifAlias}})
- Transformations:
  - Outbound traffic displayed as negative Y values
```

### 1.3 Identify Common Patterns

Look for repeated patterns across panels:
- Same query structure with different filters
- Consistent visualization settings
- Shared color schemes
- Common legend formats

This helps create reusable templates or macros in Splunk.

- --

## Step 2: Verify Data Availability in Splunk

### 2.1 Identify the Target Splunk Index

Determine where the metrics are stored:

- **Index name**: Usually a metrics index (e.g., `monitoring`, `metrics`, `network_metrics`)
- **Index type**: MUST be a metrics index (not events index)

**How to verify:**

```spl
| eventcount summarize=false index=* | dedup index | table index
```

Look for metrics indexes, then check:

```text
Settings → Indexes → [Check "Datatype" column for "Metrics"]
```

### 2.2 Understand Metric Naming Convention

Map Prometheus metric names to Splunk metric names:

**Example mapping:**

```text
Prometheus: ifHCInOctets
Splunk: snmp.ifHCInOctets.counter

Prometheus: ifHCOutOctets
Splunk: snmp.ifHCOutOctets.counter

Prometheus: up
Splunk: prometheus.up.gauge
```

**Check available metrics:**

```spl
| mstats values(metric_name) WHERE index="monitoring" span=1m
```

### 2.3 Identify Dimensions (Labels/Tags)

Prometheus labels become Splunk dimensions (fields):

**Example mapping:**

```text
Prometheus label: job="snmp"
Splunk dimension: job="snmp"

Prometheus label: instance="dc1-ethsw-1:9116"
Splunk dimension: url="dc1-ethsw-1.ciscolive.network"

Prometheus label: ifDescr="Ethernet1/1"
Splunk dimension: ifDescr="Ethernet1/1"
```

**List all dimensions for a metric:**

```spl
| mstats latest(_value) WHERE index="monitoring" AND metric_name="snmp.ifHCInOctets.counter" span=1m BY *
| head 1
```

### 2.4 Test Data Retrieval

Run a simple query to verify data is accessible:

```spl
| mstats latest(_value) WHERE index="monitoring" AND metric_name="snmp.ifHCInOctets.counter" span=1m BY url, ifDescr
| head 10
```

**Expected output:** Table showing _time, metric_name, url, ifDescr, and _value

If no results:

- Check index permissions
- Verify metric_name spelling
- Confirm time range includes recent data
- Check if metrics are being ingested (check data ingestion logs)

### 2.5 Verify Time Range and Granularity

Confirm the time range of available data:

```spl
| mstats earliest(_value) as first_seen latest(_value) as last_seen WHERE index="monitoring" span=1h
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S"), last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S")
| table first_seen last_seen
```

- --

## Step 3: Map Queries from PromQL to SPL

### 3.1 Understanding Query Equivalents

| Prometheus Function | Splunk Equivalent | Notes |
|---------------------|-------------------|-------|
| `rate()` | `rate()` in mstats | Calculates per-second rate |
| `irate()` | `rate()` in mstats | Both calculate instantaneous rate |
| `increase()` | `rate()` * time_span | Manual calculation |
| `avg_over_time()` | `avg()` in mstats | Average over time window |
| `sum()` | `sum()` in mstats | Sum aggregation |
| `count()` | `count()` in mstats | Count aggregation |
| `max()` | `max()` in mstats | Maximum value |
| `min()` | `min()` in mstats | Minimum value |
| Label filters `{job="snmp"}` | `WHERE job="snmp"` | Filter by dimension |
| Label regex `{url=~".*dc1.*"}` | `WHERE url="*dc1*"` | Wildcard matching |
| `by (label)` | `BY dimension` | Group by dimension |
| Range vectors `[5m]` | `span=5m` | Time bucket size |

### 3.2 Step-by-Step Query Conversion Process

For EACH PromQL query in a panel:

#### Step 3.2.1: Identify the Metric

**Prometheus:**

```promql
rate(ifHCInOctets[2m])
```

**Splunk metric name:**

```text
snmp.ifHCInOctets.counter
```

#### Step 3.2.2: Convert Filters (Label Matchers)

**Prometheus filters:**

```promql
{url=~".*dc1-ethsw-1.*", ifDescr=~"Ethernet.*", job="snmp"}
```

**Splunk WHERE clause:**

```text
WHERE index="monitoring"
AND url="*dc1-ethsw-1*"
AND ifDescr="Ethernet*"
AND job="snmp"
```

**Filter operator mapping:**
- `=` → `=` (exact match)
- `!=` → `!=` (not equal)
- `=~` → Use wildcards `*` or regex
- `!~` → Use `NOT` with wildcards

#### Step 3.2.3: Convert Aggregation Function

**Prometheus:**

```promql
rate(ifHCInOctets{...}[2m]) * 8
```

**Splunk:**

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in
    WHERE index="monitoring" ...
    span=2m
```

Then multiply in eval:

```spl
| eval traffic_in_bps = traffic_in * 8
```

#### Step 3.2.4: Convert Grouping (by clause)

**Prometheus:**

```promql
by (ifDescr, ifAlias)
```

**Splunk:**

```text
BY ifDescr, ifAlias
```

#### Step 3.2.5: Handle Time Series Output

**Prometheus** automatically returns time series data.

**Splunk** needs `timechart` to create time series:

```spl
| timechart span=2m values(traffic_in_bps) by interface_label
```

Or for multiple series from the same query:

```spl
| timechart span=2m values(traffic_in_bps) as "IN", values(traffic_out_bps) as "OUT" by interface_label
```

#### Step 3.2.6: Apply Unit Conversions

Common conversions:

**Octets to Bits:**

```spl
| eval traffic_bps = traffic_octets * 8
```

**Bytes to Megabytes:**

```spl
| eval traffic_mb = traffic_bytes / 1048576
```

**Percentage calculation:**

```spl
| eval utilization_pct = (traffic_bps / capacity_bps) * 100
```

#### Step 3.2.7: Handle Special Visualizations

**Negative Y-axis values (for mirrored charts):**

If Grafana shows outbound traffic as negative:

```spl
| eval traffic_out_bps = traffic_out * 8 * -1
```

**Stacked series:**

Use `timechart` with `sum` instead of `values`:

```spl
| timechart span=2m sum(traffic_bps) by interface_label
```

### 3.3 Complete Query Conversion Example

**Original Grafana/PromQL query:**

```promql
rate(ifHCInOctets{url=~".*dc1-ethsw-1.*", ifDescr=~"Ethernet.*"}[2m]) * 8
```

**Converted Splunk/SPL query:**

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in
    WHERE index="monitoring"
    AND url="*dc1-ethsw-1*"
    AND ifDescr="Ethernet*"
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps = traffic_in * 8
| eval interface_label = ifDescr." (".ifAlias.")"
| timechart span=2m values(traffic_in_bps) by interface_label
```

### 3.4 Query Optimization for Splunk

After conversion, optimize queries:

1. **Filter early**: Put most restrictive filters in the WHERE clause
2. **Limit time range**: Use specific time ranges rather than "All time"
3. **Use appropriate span**: Match the expected data granularity
4. **Reduce cardinality**: Filter out inactive interfaces or zero-traffic series
5. **Pre-aggregate when possible**: Use summary indexes for historical data

**Example optimization:**

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in
    WHERE index="monitoring"
    AND url="*dc1-ethsw-1*"
    AND ifDescr="Ethernet*"
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps = traffic_in * 8
| eval interface_label = ifDescr." (".ifAlias.")"
# Filter out interfaces with no traffic
| eventstats max(traffic_in_bps) as max_traffic by interface_label
| where max_traffic > 0
# Sort by maximum traffic to show busiest interfaces first
| sort -max_traffic
| timechart span=2m values(traffic_in_bps) by interface_label
```

- --

## Step 4: Choose the Splunk Dashboard Framework

### 4.1 Framework Options

Splunk offers two dashboard frameworks:

1. **Classic Dashboards (SimpleXML)**
2. **Dashboard Studio** (Splunk 8.2+)

### 4.2 Decision Matrix

| Criteria | Use Classic Dashboards | Use Dashboard Studio |
|----------|------------------------|----------------------|
| **Dashboard complexity** | Simple to moderate layouts | Complex, custom layouts |
| **Primary visualization** | Time series charts, tables | Executive dashboards, KPI cards |
| **Splunk version** | Any version | Splunk 8.2+ |
| **Metrics queries** | `mstats` native support | Requires more configuration |
| **Learning curve** | Lower | Higher |
| **XML control** | Full access to source XML | Limited XML editing |
| **Layout method** | Grid-based (12-column) | Absolute positioning |
| **Version control** | Easy (single XML file) | More complex (JSON) |
| **Performance** | Better for real-time updates | Can be slower with many panels |
| **Conversion ease** | Straightforward | More manual work |

### 4.3 Recommendation

**Use Classic Dashboards (SimpleXML)** for:

- Operational monitoring dashboards
- Network/infrastructure dashboards
- Dashboards with primarily time-series visualizations
- Dashboards that need to work across all Splunk versions
- When you need full control over XML for customization

**Use Dashboard Studio** for:

- Executive/C-level dashboards
- Dashboards requiring pixel-perfect layouts
- Dashboards with heavy interactivity (drilldowns, filters)
- When you need modern UI with advanced design features

**For most Grafana → Splunk conversions, Classic Dashboards are the better choice.**

- --

## Step 5: Create Dashboard Structure

### 5.1 Create New Classic Dashboard via UI

1. Navigate to **Dashboards** in Splunk:
   - From Splunk home: **Apps → Search & Reporting → Dashboards**
   - Or use the app where you want the dashboard

2. Click **"Create New Dashboard"**

3. Select **"Classic Dashboards"** (NOT Dashboard Studio)

4. Configure:
   - **Title**: Match the Grafana dashboard title
   - **ID**: Auto-generated (or customize)
   - **Description**: Optional
   - **Permissions**: Private initially (change later)

5. Choose **dashboard type**:
   - **"Form"**: If you need time range pickers or input filters
   - **"Dashboard"**: For static dashboards without inputs

6. Click **"Create"**

### 5.2 Create Dashboard via XML (Advanced)

For direct XML control:

1. Navigate to **Settings → User Interface → Views**

2. Click **"New View"**

3. Configure:
   - **View Name**: dashboard_id (e.g., `dc_switch_utilization`)
   - **View Type**: Dashboard
   - **Based on**: Create from scratch

4. Click **"Create"**

5. Click **"Edit Source"** to access raw XML

### 5.3 Basic Dashboard XML Template

Start with this template for Classic Dashboards:

```xml
<form version="1.1" theme="dark">
  <label>Dashboard Title</label>
  <description>Dashboard description</description>

  <!-- Time range picker -->
  <fieldset submitButton="false" autoRun="true">
    <input type="time" token="time_token">
      <label>Time Range</label>
      <default>
        <earliest>-24h@h</earliest>
        <latest>now</latest>
      </default>
    </input>
  </fieldset>

  <!-- Rows and panels go here -->

</form>
```

**Key attributes:**

- `version="1.1"`: Dashboard format version
- `theme="dark"`: Matches Grafana's dark theme (or use `"light"`)
- `<form>` vs `<dashboard>`: Use `<form>` if you have inputs (time pickers, dropdowns)
- `submitButton="false"`: Auto-run searches without submit button
- `autoRun="true"`: Run searches immediately on load

### 5.4 Add Time Range Picker

Match the Grafana time range:

**Last 24 hours:**

```xml
<input type="time" token="time_token">
  <label>Time Range</label>
  <default>
    <earliest>-24h@h</earliest>
    <latest>now</latest>
  </default>
</input>
```

**Last 7 days:**

```xml
<default>
  <earliest>-7d@d</earliest>
  <latest>now</latest>
</default>
```

**Last 30 days:**

```xml
<default>
  <earliest>-30d@d</earliest>
  <latest>now</latest>
</default>
```

**Custom presets:**

```xml
<input type="time" token="time_token" searchWhenChanged="true">
  <label>Time Range</label>
  <default>
    <earliest>-24h@h</earliest>
    <latest>now</latest>
  </default>
  <searchWhenChanged>true</searchWhenChanged>
</input>
```

### 5.5 Configure Auto-Refresh

Match Grafana's refresh interval:

Add to the dashboard XML at the `<form>` level:

**1-minute refresh:**

```xml
<form version="1.1" theme="dark" refresh="60">
```

**5-minute refresh:**

```xml
<form version="1.1" theme="dark" refresh="300">
```

**No auto-refresh:**

```xml
<form version="1.1" theme="dark">
```

Or configure per-search using `<refresh>` in the search block:

```xml
<search>
  <query>...</query>
  <earliest>$time_token.earliest$</earliest>
  <latest>$time_token.latest$</latest>
  <refresh>1m</refresh>
</search>
```

- --

## Step 6: Build Each Panel

### 6.1 Panel Creation Workflow

For EACH panel documented in Step 1:

1. Identify panel type
2. Add row if needed
3. Add panel element
4. Add search block with SPL query
5. Configure visualization options
6. Set panel title
7. Apply visual styling

### 6.2 Add a Logo Panel (Optional)

If the Grafana dashboard has a logo, add it:

```xml
<row>
  <panel>
    <html>
      <div style="text-align: left; padding: 15px;">
        <img src="/static/app/search/splunk_logo.png"
             alt="Splunk"
             style="height: 50px; width: auto; filter: brightness(0) invert(1); opacity: 0.95;"/>
      </div>
    </html>
  </panel>
</row>
```

**Logo options:**

1. **Built-in Splunk logo**: `/static/app/search/splunk_logo.png`
2. **Custom logo**: Place in `$SPLUNK_HOME/etc/apps/<your_app>/appserver/static/` and reference as `/static/app/<your_app>/logo.png`
3. **External URL**: Use full URL (ensure network access)
4. **Base64 encoded**: Embed image data directly in XML

**Dark mode styling:**

- `filter: brightness(0) invert(1)` makes black logos white

### 6.3 Add a Time Series Panel (Line Chart)

Most Grafana panels are time series charts. Here's the XML structure:

```xml
<row>
  <panel>
    <title>Panel Title</title>
    <chart>
      <search>
        <query>
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in
    WHERE index="monitoring"
    AND url="*dc1-ethsw-1*"
    AND ifDescr="Ethernet*"
    span=2m
    BY ifDescr, ifAlias
| eval traffic_in_bps = traffic_in * 8
| eval interface_label = ifDescr." (".ifAlias.")"
| eventstats max(traffic_in_bps) as max_traffic by interface_label
| where max_traffic > 0
| timechart span=2m values(traffic_in_bps) by interface_label
        </query>
        <earliest>$time_token.earliest$</earliest>
        <latest>$time_token.latest$</latest>
        <refresh>1m</refresh>
      </search>

      <!-- Visualization options -->
      <option name="charting.chart">line</option>
      <option name="charting.axisTitleX.text">Time</option>
      <option name="charting.axisTitleY.text">bps</option>
      <option name="charting.axisY.abbreviation">auto</option>
      <option name="charting.legend.placement">right</option>
      <option name="charting.legend.mode">seriesCompare</option>
      <option name="charting.lineWidth">2</option>
      <option name="charting.chart.showDataLabels">none</option>
      <option name="charting.chart.nullValueMode">connect</option>
      <option name="charting.seriesColors">[0x6ED0E0,0xEF843C,0xEAB839,0x6E6EF0,0x00A8E1,0xEF5350,0x4CAF50,0xFF9800]</option>
    </chart>
  </panel>
</row>
```

### 6.4 Add Multiple Panels in a Row

Splunk uses a 12-column grid. To match Grafana's 2x2 layout:

```xml
<!-- Row 1: Two panels side by side -->
<row>
  <!-- Left panel (6 columns = 50% width) -->
  <panel>
    <title>Panel 1</title>
    <chart>
      <!-- search and options -->
    </chart>
  </panel>

  <!-- Right panel (6 columns = 50% width) -->
  <panel>
    <title>Panel 2</title>
    <chart>
      <!-- search and options -->
    </chart>
  </panel>
</row>

<!-- Row 2: Two more panels -->
<row>
  <panel>
    <title>Panel 3</title>
    <chart>
      <!-- search and options -->
    </chart>
  </panel>

  <panel>
    <title>Panel 4</title>
    <chart>
      <!-- search and options -->
    </chart>
  </panel>
</row>
```

**Note:** Splunk automatically divides row width equally among panels. For custom widths, use `depends` attributes or CSS hacks.

### 6.5 Panel Type Reference

#### Time Series (Line Chart)

```xml
<chart>
  <search>...</search>
  <option name="charting.chart">line</option>
</chart>
```

#### Area Chart (Stacked)

```xml
<chart>
  <search>...</search>
  <option name="charting.chart">area</option>
  <option name="charting.chart.stackMode">stacked</option>
</chart>
```

#### Bar Chart

```xml
<chart>
  <search>...</search>
  <option name="charting.chart">bar</option>
</chart>
```

#### Single Value (Stat)

```xml
<single>
  <search>...</search>
  <option name="underLabel">Label Text</option>
  <option name="rangeColors">["0x65A637","0xF7BC38","0xF58F39","0xD93F3C"]</option>
  <option name="rangeValues">[0,30,70,100]</option>
</single>
```

#### Table

```xml
<table>
  <search>...</search>
  <option name="count">20</option>
  <option name="drilldown">none</option>
</table>
```

#### Gauge

```xml
<single>
  <search>...</search>
  <option name="useColors">1</option>
  <option name="rangeValues">[0,30,70,100]</option>
  <option name="rangeColors">["0x65A637","0xF7BC38","0xF58F39","0xD93F3C"]</option>
</single>
```

- --

## Step 7: Configure Visualizations to Match Grafana

### 7.1 Chart Options Reference

Map Grafana visualization settings to Splunk chart options:

#### Basic Chart Type

| Grafana Setting | Splunk Option |
|-----------------|---------------|
| Line chart | `<option name="charting.chart">line</option>` |
| Area chart | `<option name="charting.chart">area</option>` |
| Bar chart | `<option name="charting.chart">bar</option>` |
| Column chart | `<option name="charting.chart">column</option>` |

#### Line Style

| Grafana Setting | Splunk Option | Value |
|-----------------|---------------|-------|
| Line width: 2px | `charting.lineWidth` | `2` |
| Smooth lines | `charting.lineDashStyle` | `solid` |
| Dotted lines | `charting.lineDashStyle` | `shortDot` |
| Dashed lines | `charting.lineDashStyle` | `dash` |

#### Fill Opacity

| Grafana Setting | Splunk Option | Value |
|-----------------|---------------|-------|
| Fill opacity: 10% | `charting.chart.fillOpacity` | `0.1` |
| Fill opacity: 50% | `charting.chart.fillOpacity` | `0.5` |
| No fill | `charting.chart.fillOpacity` | `0` |

**Note:** For line charts, you may need to use `area` chart type with low opacity.

#### Y-Axis Configuration

| Grafana Setting | Splunk Option | Value |
|-----------------|---------------|-------|
| Y-axis unit: bps | `charting.axisTitleY.text` | `"bps"` |
| Y-axis auto scale | `charting.axisY.scale` | `linear` |
| Y-axis log scale | `charting.axisY.scale` | `log` |
| Y-axis min: 0 | `charting.axisY.minimumNumber` | `0` |
| Y-axis max: 100 | `charting.axisY.maximumNumber` | `100` |
| Y-axis abbreviation | `charting.axisY.abbreviation` | `auto` |
| Allow negative values | (No option needed, automatic) | - |

#### X-Axis Configuration

| Grafana Setting | Splunk Option | Value |
|-----------------|---------------|-------|
| X-axis title | `charting.axisTitleX.text` | `"Time"` |
| X-axis label rotation | `charting.axisTitleX.visibility` | `visible` |

#### Legend Configuration

| Grafana Setting | Splunk Option | Value |
|-----------------|---------------|-------|
| Legend position: Right | `charting.legend.placement` | `right` |
| Legend position: Bottom | `charting.legend.placement` | `bottom` |
| Legend position: Top | `charting.legend.placement` | `top` |
| Legend hidden | `charting.legend.placement` | `none` |
| Legend mode: List | `charting.legend.mode` | `standard` |
| Legend mode: Table | `charting.legend.mode` | `seriesCompare` |
| Show legend values | `charting.legend.mode` | `seriesCompare` |

**Legend statistics in Splunk:**

- When using `charting.legend.mode=seriesCompare`, Splunk automatically shows statistics
- The SPL query must calculate the statistics (min, max, avg, last) if not using timechart

#### Color Configuration

| Grafana Setting | Splunk Option | Example |
|-----------------|---------------|---------|
| Classic palette | `charting.seriesColors` | `[0x6ED0E0,0xEF843C,0xEAB839,0x6E6EF0]` |
| Custom colors | `charting.seriesColors` | `[0xFF0000,0x00FF00,0x0000FF]` |
| Single color | `charting.seriesColors` | `[0x00A8E1]` |

**Color palettes:**

- **Classic**: `[0x6ED0E0,0xEF843C,0xEAB839,0x6E6EF0,0x00A8E1,0xEF5350,0x4CAF50,0xFF9800]`
- **Cool**: `[0x0077B3,0x00A8E1,0x4FB3D9,0x7CBFE0]`
- **Warm**: `[0xD93F3C,0xF58F39,0xF7BC38,0xF7E032]`

#### Null Value Handling

| Grafana Setting | Splunk Option | Value |
|-----------------|---------------|-------|
| Connect null values | `charting.chart.nullValueMode` | `connect` |
| Null as zero | `charting.chart.nullValueMode` | `zero` |
| Gaps (null) | `charting.chart.nullValueMode` | `gaps` |

#### Stacking

| Grafana Setting | Splunk Option | Value |
|-----------------|---------------|-------|
| Stack: None | `charting.chart.stackMode` | `default` |
| Stack: Normal | `charting.chart.stackMode` | `stacked` |
| Stack: 100% | `charting.chart.stackMode` | `stacked100` |

#### Data Labels

| Grafana Setting | Splunk Option | Value |
|-----------------|---------------|-------|
| Show data labels | `charting.chart.showDataLabels` | `all` |
| Hide data labels | `charting.chart.showDataLabels` | `none` |
| Min/max only | `charting.chart.showDataLabels` | `minmax` |

### 7.2 Complete Visualization Example

Here's a fully configured time series panel matching Grafana:

```xml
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

    <!-- Chart Type -->
    <option name="charting.chart">line</option>

    <!-- Axes -->
    <option name="charting.axisTitleX.text">Time</option>
    <option name="charting.axisTitleY.text">bps</option>
    <option name="charting.axisY.abbreviation">auto</option>
    <option name="charting.axisY.scale">linear</option>

    <!-- Legend -->
    <option name="charting.legend.placement">right</option>
    <option name="charting.legend.mode">seriesCompare</option>
    <option name="charting.legend.labelStyle.overflowMode">ellipsisMiddle</option>

    <!-- Line Style -->
    <option name="charting.lineWidth">2</option>
    <option name="charting.lineDashStyle">solid</option>

    <!-- Null Handling -->
    <option name="charting.chart.nullValueMode">connect</option>

    <!-- Data Labels -->
    <option name="charting.chart.showDataLabels">none</option>

    <!-- Colors -->
    <option name="charting.seriesColors">[0x6ED0E0,0xEF843C,0xEAB839,0x6E6EF0,0x00A8E1,0xEF5350,0x4CAF50,0xFF9800]</option>

    <!-- Chart Appearance -->
    <option name="charting.chart.showMarkers">false</option>
    <option name="charting.drilldown">none</option>

    <!-- Background (transparent for dark theme) -->
    <option name="charting.backgroundColor">transparent</option>
    <option name="charting.chart.backgroundColor">transparent</option>
  </chart>
</panel>
```

### 7.3 Handling Special Grafana Features

#### Transformations: Negative Y-Axis (Mirrored Charts)

If Grafana displays some series as negative values (e.g., outbound traffic):

In the SPL query, multiply by -1:

```spl
| eval traffic_out_bps = traffic_out * 8 * -1
```

#### Transformations: Rename Series

To create friendly series names:

```spl
| eval interface_label = ifDescr." (".ifAlias.")"
| timechart span=2m values(traffic_in_bps) by interface_label
```

#### Overrides: Per-Series Colors

Splunk assigns colors in order. To control specific series colors, ensure consistent series ordering:

```spl
| sort -interface_max_traffic
```

Or use series-specific field names and control colors:

```spl
| timechart span=2m
    values(eval(if(ifDescr=="Ethernet1/1", traffic_bps, null()))) as "Ethernet1/1",
    values(eval(if(ifDescr=="Ethernet1/2", traffic_bps, null()))) as "Ethernet1/2"
```

Then set colors for each series explicitly.

#### Thresholds: Reference Lines

To add threshold lines (e.g., 1 Gbps warning line):

Add to the chart options:

```xml
<option name="charting.chart.rangeValues">[0,1000000000]</option>
<option name="charting.chart.rangeColors">["0x65A637","0xF7BC38"]</option>
```

This creates color zones based on Y-axis values.

#### Annotations: Time Markers

Splunk doesn't have native annotation support like Grafana. Workarounds:

1. **Add events as a separate series:**

```spl
| union
    [ | mstats ... | timechart ... ]
    [ search index=events event_type="maintenance" | eval marker=1 | timechart max(marker) as "Maintenance Window" ]
```

2. **Use HTML panels** with JavaScript to overlay markers (advanced).

- --

## Step 8: Test and Validate

### 8.1 Data Validation Checklist

For each panel, verify:

- [ ] **Query returns data**: Run the SPL query independently in Search
- [ ] **Time range is correct**: Check that time token is applied
- [ ] **Series count matches**: Number of series matches Grafana (or expected count)
- [ ] **Series labels are correct**: Interface names/descriptions match
- [ ] **Values are in correct units**: bps, %, etc.
- [ ] **Scale matches Grafana**: Y-axis range is similar
- [ ] **Time granularity matches**: Sampling interval (span) is correct
- [ ] **Legend shows correct stats**: Mean, Max, Last values are present

### 8.2 Visual Validation Checklist

Compare the Splunk dashboard side-by-side with Grafana:

- [ ] **Layout matches**: Panel arrangement is the same
- [ ] **Panel titles match**: Exact or equivalent titles
- [ ] **Colors are similar**: Series colors are recognizable
- [ ] **Line styles match**: Line width and smoothness
- [ ] **Legend format matches**: Position and statistics shown
- [ ] **Y-axis labels match**: Units and formatting
- [ ] **Overall theme matches**: Dark/light mode

### 8.3 Functional Validation Checklist

Test dashboard functionality:

- [ ] **Time range picker works**: Changing time range updates all panels
- [ ] **Auto-refresh works**: Dashboard updates at the specified interval
- [ ] **Queries complete in reasonable time**: < 10 seconds for most panels
- [ ] **No error messages**: All panels load without errors
- [ ] **Responsive to window size**: Panels resize appropriately
- [ ] **Drilldowns work** (if implemented): Clicking elements navigates correctly
- [ ] **Filters work** (if implemented): Input tokens update panels

### 8.4 Performance Validation

Check dashboard performance:

```text
Settings → Monitoring Console → Search → Search Activity
```

Look for:

- Search completion times (should be < 10s for most queries)
- Search memory usage
- Any failed or slow searches

### 8.5 Common Issues and Fixes

| Issue | Cause | Solution |
|-------|-------|----------|
| No data showing | Wrong index type | Ensure index is a metrics index, not events |
| No data showing | Wrong metric name | Verify metric names with `mstats values(metric_name)` in a search |
| Series names are ugly | Missing label concatenation | Add `eval interface_label = ifDescr." (".ifAlias.")"` |
| Too many series | No filtering | Add filter like `where max_traffic > 0` |
| Wrong time granularity | Wrong span value | Match span to Prometheus range vector (e.g., `[2m]` → `span=2m`) |
| Legend missing stats | Wrong legend mode | Use `charting.legend.mode=seriesCompare` |
| Negative values not showing | Missing calculation | Add `eval traffic_out = traffic_out * -1` |
| Query too slow | Large time range or high cardinality | Add filters, reduce time range, or use summary index |
| Colors don't match | Wrong color palette | Set `charting.seriesColors` explicitly |

- --

## Step 9: Optimize Performance

### 9.1 Query Optimization Techniques

#### Technique 1: Filter Early and Aggressively

Put the most restrictive filters in the WHERE clause:

**Before:**

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in WHERE index="monitoring" span=2m BY url, ifDescr
| search url="*dc1-ethsw-1*"
```

**After:**

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in WHERE index="monitoring" AND url="*dc1-ethsw-1*" span=2m BY ifDescr
```

#### Technique 2: Reduce Time Range for Testing

While developing, use shorter time ranges:

**Development:**

```xml
<earliest>-1h@h</earliest>
<latest>now</latest>
```

**Production:**

```xml
<earliest>-24h@h</earliest>
<latest>now</latest>
```

#### Technique 3: Increase Span for Historical Data

For dashboards showing long time ranges, increase span:

**1-hour window: span=1m**

```text
span=1m
```

**24-hour window: span=2m or span=5m**

```text
span=5m
```

**7-day window: span=30m or span=1h**

```text
span=1h
```

#### Technique 4: Filter Out Zero-Traffic Interfaces

Reduce cardinality by removing inactive interfaces:

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in WHERE index="monitoring" span=2m BY ifDescr, ifAlias
| eval traffic_in_bps = traffic_in * 8
| eventstats max(traffic_in_bps) as max_traffic by ifDescr
| where max_traffic > 0
```

#### Technique 5: Use Summary Indexing

For frequently accessed dashboards with historical data:

**Step 1: Create a scheduled search** (e.g., every 5 minutes):

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out
    WHERE index="monitoring" span=2m BY url, ifDescr, ifAlias
| eval traffic_in_bps = traffic_in * 8
| eval traffic_out_bps = traffic_out * 8
| collect index=summary_monitoring source=interface_utilization
```

**Step 2: Update dashboard queries** to use summary index:

```text
index=summary_monitoring source=interface_utilization url="*dc1-ethsw-1*"
| timechart span=2m values(traffic_in_bps) by ifDescr
```

#### Technique 6: Limit Series with head or tail

If there are too many interfaces, limit to top N:

```spl
| sort -interface_max_traffic
| streamstats count as rank by interface_label
| where rank <= 10
```

### 9.2 Dashboard-Level Optimizations

#### Use Search Base Queries

If multiple panels use similar queries, use a base search:

```xml
<search id="base_search">
  <query>
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in rate(snmp.ifHCOutOctets.counter) as traffic_out
    WHERE index="monitoring" span=2m BY url, ifDescr, ifAlias
| eval traffic_in_bps = traffic_in * 8
| eval traffic_out_bps = traffic_out * 8
| eval interface_label = ifDescr." (".ifAlias.")"
  </query>
  <earliest>$time_token.earliest$</earliest>
  <latest>$time_token.latest$</latest>
</search>

<row>
  <panel>
    <chart>
      <search base="base_search">
        <query>
| search url="*dc1-ethsw-1*"
| timechart span=2m values(traffic_in_bps) by interface_label
        </query>
      </search>
    </chart>
  </panel>

  <panel>
    <chart>
      <search base="base_search">
        <query>
| search url="*dc1-ethsw-2*"
| timechart span=2m values(traffic_in_bps) by interface_label
        </query>
      </search>
    </chart>
  </panel>
</row>
```

This runs the base query once and reuses results for all dependent panels.

#### Disable Auto-Refresh for Inactive Tabs

If users keep the dashboard open but inactive, excessive refreshes can impact performance. Splunk automatically pauses refresh when the tab is inactive.

#### Use Post-Processing for Similar Panels

If multiple panels need the same data with slight variations, use post-processing searches:

```xml
<search id="traffic_base">
  <query>
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in WHERE index="monitoring" span=2m BY url, ifDescr
| eval traffic_in_bps = traffic_in * 8
  </query>
  <earliest>$time_token.earliest$</earliest>
  <latest>$time_token.latest$</latest>
</search>

<panel>
  <chart>
    <search base="traffic_base">
      <query>
| search url="*dc1*"
| timechart span=2m max(traffic_in_bps) by ifDescr
      </query>
    </search>
  </chart>
</panel>
```

- --

## Step 10: Document Differences and Limitations

### 10.1 Create a Comparison Document

Document any differences between the Grafana and Splunk versions:

```markdown
## Differences from Grafana Dashboard

### Visual Differences
1. **Color Palette**: Splunk uses a slightly different default palette. Custom colors applied to match Grafana as closely as possible.
2. **Legend Position**: Grafana legend is more compact. Splunk legend may be slightly taller.
3. **Hover Tooltip**: Splunk tooltip shows all series at the time point, whereas Grafana shows only the hovered series.

### Functional Differences
1. **Annotations**: Grafana supports annotations for events. Not natively supported in Splunk (workaround: add as separate series).
2. **Per-Series Overrides**: Grafana allows per-series line width and style. Splunk applies settings globally (workaround: separate panels or complex eval statements).
3. **Variable Interpolation**: Grafana variables syntax ($variable) differs from Splunk tokens ($token$).

### Data Differences
1. **Sampling Interval**: Grafana uses Prometheus instant rate (irate). Splunk uses mstats rate() which may calculate slightly differently depending on span.
2. **Missing Data Handling**: Prometheus and Splunk may handle missing data points differently. Configured nullValueMode to match.

### Performance
- Grafana dashboard loads in ~2 seconds
- Splunk dashboard loads in ~5 seconds (4 panels with 2-minute span over 24 hours)
- Consider enabling summary indexing for faster load times on larger time ranges.
```

### 10.2 Document Known Limitations

```markdown
## Known Limitations

1. **Maximum Series per Panel**: Splunk performs best with <50 series per panel. Current panels filtered to show only active interfaces.

2. **Real-Time Streaming**: Unlike Grafana's live tail, Splunk dashboards refresh at fixed intervals. Set to 1 minute to match Grafana.

3. **Color Consistency**: Series colors may change if interfaces come online/offline (series order changes). To ensure consistent colors, maintain fixed series list.

4. **Mobile View**: Splunk mobile view differs from desktop. Test on mobile devices if users will access dashboards via phone/tablet.

5. **Alerting**: Grafana alerts are configured separately from dashboards. In Splunk, create correlation searches or scheduled alerts independently of the dashboard.
```

### 10.3 Document Required Maintenance

```markdown
## Maintenance Tasks

### Daily
- Verify all panels are loading data
- Check search performance (Settings → Search Activity)

### Weekly
- Review interface inventory (ensure active interfaces are showing)
- Check for new interfaces that should be included
- Validate threshold settings are still appropriate

### Monthly
- Review dashboard performance metrics
- Update interface labels (ifAlias) if network topology changed
- Archive old summary index data if using summary indexing

### Quarterly
- Review color scheme and visual consistency
- User feedback session: gather improvement suggestions
- Update documentation if queries or panels changed
```

### 10.4 Create a Troubleshooting Guide

```markdown
## Troubleshooting Guide

### Issue: Panel Shows "No Results Found"

**Possible Causes:**
1. Wrong index name
2. Wrong metric name
3. No data in the selected time range
4. Index permissions issue
5. Metrics not being collected

**Solutions:**
1. Verify index name: `| eventcount summarize=false index=* | dedup index | table index`
2. Check metric names: `| mstats values(metric_name) WHERE index="monitoring"`
3. Expand time range to verify data exists
4. Check permissions: Settings → Access Controls → Roles
5. Verify data ingestion: Check inputs and data sources

### Issue: Query Takes Too Long

**Solutions:**
1. Reduce time range for testing
2. Increase span (e.g., from 1m to 5m)
3. Add more specific filters in WHERE clause
4. Reduce number of series (limit interfaces)
5. Use summary indexing for historical data

### Issue: Series Labels Are Incorrect

**Solutions:**
1. Check field extraction: `| mstats latest(_value) WHERE index="monitoring" BY *`
2. Verify ifAlias dimension exists and is populated
3. Update eval statement to construct labels correctly
4. Check for special characters in ifAlias (may need escaping)

### Issue: Charts Don't Match Grafana

**Solutions:**
1. Verify span matches Prometheus range vector
2. Check unit conversions (octets → bits, etc.)
3. Confirm rate() calculation matches irate() behavior
4. Review visualization options (line width, colors, legend)
5. Ensure null handling mode is set correctly
```

- --

## Step 11: Final Review and Handoff

### 11.1 Pre-Deployment Checklist

Before deploying to production:

- [ ] All panels load data successfully
- [ ] Visual appearance closely matches Grafana
- [ ] Time range picker works correctly
- [ ] Auto-refresh is configured appropriately
- [ ] Dashboard permissions are set (shared in app, not private)
- [ ] Dashboard description is clear
- [ ] All queries are optimized
- [ ] Performance is acceptable (<10s per panel)
- [ ] Documentation is complete
- [ ] Stakeholders have reviewed and approved

### 11.2 Export Dashboard XML

For version control and backup:

1. Navigate to the dashboard
2. Click **"Edit"**
3. Click **"Edit Source"**
4. Copy the entire XML
5. Save to a file: `dc_switch_utilization.xml`
6. Commit to version control system (Git)

### 11.3 Set Dashboard Permissions

Make the dashboard accessible to the appropriate teams:

1. Navigate to the dashboard
2. Click **"Edit"** → **"Permissions"**
3. Choose:
   - **Private**: Only you
   - **Shared in App**: All users of the app
   - **Global**: All Splunk users
4. Set read/write permissions for specific roles:
   - **Network Operations**: Read
   - **SOC Team**: Read
   - **Dashboard Admins**: Read + Write

### 11.4 Add to Navigation Menu (Optional)

For easier access, add the dashboard to the app's navigation menu:

**Option 1: Via UI (if available in your Splunk version)**
1. Settings → User Interface → Navigation menus
2. Select the app
3. Add a new menu item pointing to the dashboard

**Option 2: Edit nav.xml**
1. Edit `$SPLUNK_HOME/etc/apps/<your_app>/local/nav.xml`
2. Add:

```xml
<view name="dc_switch_utilization" label="DC Switch Utilization" />
```

### 11.5 Create User Documentation

Provide a brief user guide for the dashboard:

```markdown
# Data Centre Switch Port Utilization Dashboard - User Guide

## Purpose
This dashboard monitors network interface utilization for data center switches.

## How to Use

### Time Range
Use the time picker at the top to change the displayed time range. Default is last 24 hours.

### Panels
Each panel shows one switch:
- **Top Left**: DC1-ETHSW-1
- **Top Right**: DC1-ETHSW-2
- **Bottom Left**: DC2-ETHSW-1
- **Bottom Right**: DC2-ETHSW-2

### Reading the Charts
- **Blue/positive lines**: Inbound traffic (IN)
- **Red/negative lines**: Outbound traffic (OUT)
- **Y-axis**: Bits per second (bps)
- **Legend**: Shows Mean, Max, and Last values

### Understanding the Data
- Each line represents one network interface
- Interface names follow the format: "Ethernet1/1 (Server-Link-01)"
- Only active interfaces (with traffic) are shown
- Data updates every 1 minute

### Troubleshooting
- If no data appears, verify the time range includes recent data
- If panels are slow, try reducing the time range
- For questions, contact the Network Operations team
```

### 11.6 Training and Handoff

Schedule a brief training session for dashboard users:

1. **Live Demo**: Walk through each panel and explain the data
2. **Q&A**: Answer questions about interpretation and usage
3. **Feedback**: Gather suggestions for improvements
4. **Support**: Provide contact information for issues

### 11.7 Monitoring Dashboard Usage

After deployment, track dashboard usage:

```text
index=_audit action="dashboard_view" dashboard="dc_switch_utilization"
| stats count as views by user
| sort -views
```

This helps understand adoption and identify power users who may provide valuable feedback.

- --

## Appendix A: Common PromQL to SPL Conversions

### A.1 Basic Metrics Queries

| PromQL | Splunk SPL |
|--------|------------|
| `metric_name{label="value"}` | `mstats latest(_value) WHERE index="monitoring" AND label="value" BY metric_name` |
| `metric_name[5m]` | `mstats latest(_value) WHERE index="monitoring" span=5m BY metric_name` |

### A.2 Rate Functions

| PromQL | Splunk SPL |
|--------|------------|
| `rate(metric[5m])` | `mstats rate(metric) WHERE index="monitoring" span=5m` |
| `irate(metric[5m])` | `mstats rate(metric) WHERE index="monitoring" span=5m` |
| `increase(metric[5m])` | `mstats rate(metric) as rate WHERE ... span=5m` then `eval increase=rate*300` |

### A.3 Aggregation Functions

| PromQL | Splunk SPL |
|--------|------------|
| `sum(metric)` | `mstats sum(metric) WHERE index="monitoring"` |
| `avg(metric)` | `mstats avg(metric) WHERE index="monitoring"` |
| `max(metric)` | `mstats max(metric) WHERE index="monitoring"` |
| `min(metric)` | `mstats min(metric) WHERE index="monitoring"` |
| `count(metric)` | `mstats count WHERE index="monitoring" AND metric_name="metric"` |

### A.4 Aggregation with Grouping

| PromQL | Splunk SPL |
|--------|------------|
| `sum(metric) by (label)` | `mstats sum(metric) WHERE index="monitoring" BY label` |
| `avg(metric) by (label1, label2)` | `mstats avg(metric) WHERE index="monitoring" BY label1, label2` |

### A.5 Label Filters

| PromQL | Splunk SPL |
|--------|------------|
| `{label="value"}` | `WHERE label="value"` |
| `{label!="value"}` | `WHERE label!="value"` |
| `{label=~"regex"}` | `WHERE label="*pattern*"` (use wildcards) or use regex command |
| `{label!~"regex"}` | `WHERE NOT label="*pattern*"` |

### A.6 Math Operations

| PromQL | Splunk SPL |
|--------|------------|
| `metric * 8` | `eval result = metric * 8` |
| `metric1 + metric2` | `eval result = metric1 + metric2` |
| `metric1 / metric2` | `eval result = metric1 / metric2` |
| `abs(metric)` | `eval result = abs(metric)` |

### A.7 Time-based Aggregations

| PromQL | Splunk SPL |
|--------|------------|
| `avg_over_time(metric[5m])` | `mstats avg(metric) WHERE index="monitoring" span=5m` |
| `sum_over_time(metric[5m])` | `mstats sum(metric) WHERE index="monitoring" span=5m` |
| `max_over_time(metric[5m])` | `mstats max(metric) WHERE index="monitoring" span=5m` |
| `min_over_time(metric[5m])` | `mstats min(metric) WHERE index="monitoring" span=5m` |

- --

## Appendix B: Splunk Chart Options Reference

### B.1 Chart Types

```xml
<option name="charting.chart">line</option>          <!-- Line chart -->
<option name="charting.chart">area</option>          <!-- Area chart -->
<option name="charting.chart">column</option>        <!-- Column chart (vertical bars) -->
<option name="charting.chart">bar</option>           <!-- Bar chart (horizontal bars) -->
<option name="charting.chart">pie</option>           <!-- Pie chart -->
<option name="charting.chart">scatter</option>       <!-- Scatter plot -->
<option name="charting.chart">bubble</option>        <!-- Bubble chart -->
```

### B.2 Legend Options

```xml
<option name="charting.legend.placement">right</option>     <!-- right, left, top, bottom, none -->
<option name="charting.legend.mode">standard</option>       <!-- standard, seriesCompare -->
<option name="charting.legend.labelStyle.overflowMode">ellipsisMiddle</option>  <!-- ellipsisEnd, ellipsisMiddle, ellipsisNone -->
```

### B.3 Axis Options

```xml
<!-- Y-Axis -->
<option name="charting.axisTitleY.text">Label</option>
<option name="charting.axisTitleY.visibility">visible</option>
<option name="charting.axisY.scale">linear</option>          <!-- linear, log -->
<option name="charting.axisY.minimumNumber">0</option>
<option name="charting.axisY.maximumNumber">100</option>
<option name="charting.axisY.abbreviation">auto</option>     <!-- auto, none, k, m, b, t -->

<!-- X-Axis -->
<option name="charting.axisTitleX.text">Time</option>
<option name="charting.axisTitleX.visibility">visible</option>
<option name="charting.axisLabelsX.majorUnit">auto</option>
```

### B.4 Line Chart Options

```xml
<option name="charting.lineWidth">2</option>
<option name="charting.chart.showMarkers">false</option>
<option name="charting.chart.nullValueMode">connect</option>  <!-- connect, zero, gaps -->
<option name="charting.lineDashStyle">solid</option>          <!-- solid, shortDash, shortDot, dash, dashDot, longDash, longDashDot -->
```

### B.5 Area Chart Options

```xml
<option name="charting.chart.stackMode">default</option>      <!-- default, stacked, stacked100 -->
<option name="charting.chart.fillOpacity">0.5</option>        <!-- 0 to 1 -->
```

### B.6 Color Options

```xml
<option name="charting.seriesColors">[0x6ED0E0,0xEF843C,0xEAB839]</option>
<option name="charting.backgroundColor">transparent</option>
<option name="charting.chart.backgroundColor">transparent</option>
<option name="charting.fieldColors">{"field_name": 0xFF0000}</option>
```

### B.7 Data Label Options

```xml
<option name="charting.chart.showDataLabels">none</option>    <!-- none, all, minmax -->
```

### B.8 Drilldown Options

```xml
<option name="charting.drilldown">all</option>                <!-- all, none -->
```

- --

## Appendix C: Metrics Index Setup

### C.1 Create Metrics Index

If the metrics index doesn't exist, create it:

1. Navigate to **Settings → Indexes**
2. Click **"New Index"**
3. Configure:
   - **Index Name**: `monitoring`
   - **Index Data Type**: **Metrics**
   - **Max Size**: Appropriate for your environment
   - **Retention**: Based on compliance requirements

### C.2 Configure HEC (HTTP Event Collector) for Metrics

If ingesting metrics via HEC:

1. Navigate to **Settings → Data Inputs → HTTP Event Collector**
2. Click **"New Token"**
3. Configure:
   - **Name**: `metrics_hec_token`
   - **Source type**: Leave default or use custom
   - **Allowed Indexes**: Select `monitoring`
   - **Enable**: Yes

4. Copy the token value

5. Configure your metric collector (Telegraf, custom script) to send to:

```text
   https://splunk.example.com:8088/services/collector
   Authorization: Splunk <HEC_TOKEN>
```

### C.3 Verify Metrics Ingestion

After configuring ingestion, verify metrics are arriving:

```spl
| mstats latest(_value) WHERE index="monitoring" span=1m
| head 10
```

Expected output: Table with _time, metric_name, dimensions, and _value

- --

## Appendix D: Performance Tuning

### D.1 Identify Slow Searches

```text
index=_audit action=search user="*" earliest=-1h
| stats avg(total_run_time) as avg_time max(total_run_time) as max_time count by search_id
| where avg_time > 10
| sort -avg_time
```

### D.2 Search Optimization Checklist

- [ ] Filters in WHERE clause (not post-processing with search)
- [ ] Appropriate span for time range
- [ ] Field extractions only for needed fields
- [ ] Avoid unnecessary eval statements
- [ ] Use stats/timechart efficiently (don't duplicate aggregations)
- [ ] Limit series cardinality (filter out inactive items)

### D.3 Summary Indexing Template

Create a scheduled search to populate a summary index:

```spl
| mstats rate(snmp.ifHCInOctets.counter) as traffic_in
    WHERE index="monitoring"
    span=2m
    BY url, ifDescr, ifAlias
| eval traffic_in_bps = traffic_in * 8
| eval interface_label = ifDescr." (".ifAlias.")"
| collect index=summary_monitoring source=interface_metrics marker="search_name=interface_traffic_summary"
```

Schedule: Every 2 minutes
Time range: -5m to now

Then use in dashboards:

```text
index=summary_monitoring source=interface_metrics url="*dc1-ethsw-1*"
| timechart span=2m values(traffic_in_bps) by interface_label
```

- --

## Appendix E: Complete Dashboard XML Template

Here's a complete working example for a 2x2 dashboard:

```xml
<form version="1.1" theme="dark">
  <label>Data Centre Switch Port Utilization</label>
  <description>Network interface utilization for data center switches</description>

  <!-- Time Range Picker -->
  <fieldset submitButton="false" autoRun="true">
    <input type="time" token="time_token" searchWhenChanged="true">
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
          <img src="/static/app/search/splunk_logo.png"
               alt="Splunk"
               style="height: 50px; width: auto; filter: brightness(0) invert(1); opacity: 0.95;"/>
        </div>
      </html>
    </panel>
  </row>

  <!-- Row 1 -->
  <row>
    <!-- Panel 1: DC1-ETHSW-1 -->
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
        <option name="charting.axisY.abbreviation">auto</option>
        <option name="charting.legend.placement">right</option>
        <option name="charting.legend.mode">seriesCompare</option>
        <option name="charting.lineWidth">2</option>
        <option name="charting.chart.nullValueMode">connect</option>
        <option name="charting.seriesColors">[0x6ED0E0,0xEF843C,0xEAB839,0x6E6EF0,0x00A8E1,0xEF5350,0x4CAF50,0xFF9800]</option>
      </chart>
    </panel>

    <!-- Panel 2: DC1-ETHSW-2 -->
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
        <option name="charting.axisY.abbreviation">auto</option>
        <option name="charting.legend.placement">right</option>
        <option name="charting.legend.mode">seriesCompare</option>
        <option name="charting.lineWidth">2</option>
        <option name="charting.chart.nullValueMode">connect</option>
        <option name="charting.seriesColors">[0x6ED0E0,0xEF843C,0xEAB839,0x6E6EF0,0x00A8E1,0xEF5350,0x4CAF50,0xFF9800]</option>
      </chart>
    </panel>
  </row>

  <!-- Row 2 -->
  <row>
    <!-- Panel 3: DC2-ETHSW-1 -->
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
        <option name="charting.axisY.abbreviation">auto</option>
        <option name="charting.legend.placement">right</option>
        <option name="charting.legend.mode">seriesCompare</option>
        <option name="charting.lineWidth">2</option>
        <option name="charting.chart.nullValueMode">connect</option>
        <option name="charting.seriesColors">[0x6ED0E0,0xEF843C,0xEAB839,0x6E6EF0,0x00A8E1,0xEF5350,0x4CAF50,0xFF9800]</option>
      </chart>
    </panel>

    <!-- Panel 4: DC2-ETHSW-2 -->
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
        <option name="charting.axisY.abbreviation">auto</option>
        <option name="charting.legend.placement">right</option>
        <option name="charting.legend.mode">seriesCompare</option>
        <option name="charting.lineWidth">2</option>
        <option name="charting.chart.nullValueMode">connect</option>
        <option name="charting.seriesColors">[0x6ED0E0,0xEF843C,0xEAB839,0x6E6EF0,0x00A8E1,0xEF5350,0x4CAF50,0xFF9800]</option>
      </chart>
    </panel>
  </row>
</form>
```

- --

## Summary

This guide provides comprehensive instructions for converting Grafana dashboards to Splunk. The key principles are:

1. **Thorough Analysis**: Document every aspect of the source dashboard
2. **Data Verification**: Ensure metrics are available in Splunk before building
3. **Query Conversion**: Carefully map PromQL to SPL with mstats
4. **Visual Matching**: Configure Splunk visualizations to closely match Grafana
5. **Testing**: Validate data accuracy and visual appearance
6. **Optimization**: Ensure queries perform efficiently
7. **Documentation**: Record differences and provide user guides

By following these steps methodically, you can create Splunk dashboards that faithfully reproduce the functionality and appearance of Grafana dashboards.
