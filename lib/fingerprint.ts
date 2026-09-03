export interface TechSignature {
  name: string;
  category: 'Web Server' | 'Frontend' | 'CMS' | 'CDN / Edge' | 'Backend / Runtime' | 'Analytics & Ads';
  match: (headers: Record<string, string>, html: string) => boolean;
}

export const TECH_CATALOG: TechSignature[] = [
  // Web Servers & Proxies
  {
    name: 'Nginx',
    category: 'Web Server',
    match: (h) => (h['server'] || '').toLowerCase().includes('nginx'),
  },
  {
    name: 'Apache HTTP Server',
    category: 'Web Server',
    match: (h) => (h['server'] || '').toLowerCase().includes('apache'),
  },
  {
    name: 'Microsoft IIS',
    category: 'Web Server',
    match: (h) => (h['server'] || '').toLowerCase().includes('microsoft-iis'),
  },
  {
    name: 'Caddy',
    category: 'Web Server',
    match: (h) => (h['server'] || '').toLowerCase().includes('caddy'),
  },
  {
    name: 'LiteSpeed',
    category: 'Web Server',
    match: (h) => (h['server'] || '').toLowerCase().includes('litespeed'),
  },

  // Cloud Edges & CDNs
  {
    name: 'Cloudflare',
    category: 'CDN / Edge',
    match: (h) => !!h['cf-ray'] || (h['server'] || '').toLowerCase().includes('cloudflare'),
  },
  {
    name: 'Vercel Edge',
    category: 'CDN / Edge',
    match: (h) => !!h['x-vercel-id'] || !!h['x-vercel-cache'],
  },
  {
    name: 'AWS CloudFront',
    category: 'CDN / Edge',
    match: (h) => !!h['x-amz-cf-id'] || !!h['x-amz-cf-pop'],
  },
  {
    name: 'Fastly CDN',
    category: 'CDN / Edge',
    match: (h) => !!h['x-fastly-request-id'] || !!h['x-vcl'],
  },
  {
    name: 'Netlify',
    category: 'CDN / Edge',
    match: (h) => (h['server'] || '').toLowerCase().includes('netlify'),
  },

  // Content Management Systems (CMS)
  {
    name: 'WordPress',
    category: 'CMS',
    match: (h, html) =>
      html.includes('/wp-content/') ||
      html.includes('/wp-includes/') ||
      html.includes('name="generator" content="WordPress') ||
      !!h['x-pingback'],
  },
  {
    name: 'Shopify',
    category: 'CMS',
    match: (h, html) =>
      html.includes('cdn.shopify.com') ||
      html.includes('Shopify.shop') ||
      !!h['x-shopid'],
  },
  {
    name: 'Joomla',
    category: 'CMS',
    match: (_, html) =>
      html.includes('name="generator" content="Joomla') ||
      html.includes('/media/jui/'),
  },
  {
    name: 'Drupal',
    category: 'CMS',
    match: (h, html) =>
      !!h['x-drupal-cache'] ||
      !!h['x-generator']?.toLowerCase().includes('drupal') ||
      html.includes('Drupal.settings'),
  },
  {
    name: 'Wix',
    category: 'CMS',
    match: (h, html) =>
      (h['server'] || '').toLowerCase().includes('wix') ||
      html.includes('static.wixstatic.com'),
  },

  // Frontend Frameworks & Libraries
  {
    name: 'React',
    category: 'Frontend',
    match: (_, html) =>
      html.includes('data-reactroot') ||
      html.includes('react-dom') ||
      html.includes('_reactListening'),
  },
  {
    name: 'Next.js',
    category: 'Frontend',
    match: (h, html) =>
      html.includes('__NEXT_DATA__') ||
      html.includes('/_next/static/') ||
      !!h['x-nextjs-cache'],
  },
  {
    name: 'Vue.js',
    category: 'Frontend',
    match: (_, html) =>
      html.includes('data-v-') ||
      html.includes('vue.global.js') ||
      html.includes('__vue__'),
  },
  {
    name: 'Nuxt.js',
    category: 'Frontend',
    match: (h, html) =>
      html.includes('__NUXT__') ||
      html.includes('/_nuxt/') ||
      !!h['x-powered-by']?.toLowerCase().includes('nuxt'),
  },
  {
    name: 'Angular',
    category: 'Frontend',
    match: (_, html) =>
      html.includes('ng-version=') ||
      html.includes('ng-app=') ||
      html.includes('_ngcontent'),
  },
  {
    name: 'Tailwind CSS',
    category: 'Frontend',
    match: (_, html) =>
      /\b(text-[a-z]+-[0-9]{2,3}|bg-[a-z]+-[0-9]{2,3}|flex-col|items-center)\b/.test(html),
  },

  // Backend / Runtime
  {
    name: 'PHP',
    category: 'Backend / Runtime',
    match: (h, html) =>
      (h['x-powered-by'] || '').toLowerCase().includes('php') ||
      html.includes('.php?') ||
      (h['set-cookie'] || '').includes('PHPSESSID'),
  },
  {
    name: 'Express / Node.js',
    category: 'Backend / Runtime',
    match: (h) => (h['x-powered-by'] || '').toLowerCase().includes('express'),
  },
  {
    name: 'ASP.NET',
    category: 'Backend / Runtime',
    match: (h) =>
      !!h['x-aspnet-version'] ||
      (h['x-powered-by'] || '').includes('ASP.NET') ||
      (h['set-cookie'] || '').includes('ASP.NET_SessionId'),
  },

  // Analytics & Ads
  {
    name: 'Google Analytics / GTM',
    category: 'Analytics & Ads',
    match: (_, html) =>
      html.includes('googletagmanager.com/gtm.js') ||
      html.includes('google-analytics.com/analytics.js'),
  },
  {
    name: 'Meta Pixel',
    category: 'Analytics & Ads',
    match: (_, html) => html.includes('connect.facebook.net/en_US/fbevents.js'),
  },
];

export function detectTechnologies(
  headers: Record<string, string>,
  html: string
): { name: string; category: string }[] {
  const detected: { name: string; category: string }[] = [];

  for (const tech of TECH_CATALOG) {
    try {
      if (tech.match(headers, html)) {
        detected.push({ name: tech.name, category: tech.category });
      }
    } catch {}
  }

  return detected;
}