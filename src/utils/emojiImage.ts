import { ref } from 'vue';
import { useSettingsStore } from '../stores/settings';
import { getMemoryCachedResourceSync, loadImageResource } from './resourceCache';

/**
 * 酷安图片 CDN 的防盗链规则会拦截 WebView 直接发出的图片请求：
 * 请求头 Accept 为 image/* 且缺少酷安域名 Referer 时返回 567 拦截页。
 * 表情图片因此统一经 Rust 原生图片代理（自带酷安 Referer）读取并转成 data URL，
 * 数据就绪后通过版本号驱动使用 v-html 的组件重新渲染。
 */
const emojiImageVersion = ref(0);
const pending = new Set<string>();
const failed = new Set<string>();

function isRemoteEmojiUrl(url: string): boolean {
  return /^https?:\/\//i.test(url);
}

function readCacheOptions(): { cacheDir?: string; cacheTtlDays?: number } {
  try {
    const settings = useSettingsStore().settings;
    return { cacheDir: settings.cachePath, cacheTtlDays: settings.cacheTtlDays };
  } catch {
    return {};
  }
}

async function fetchEmojiDataUrl(resourceUrl: string): Promise<string> {
  // 动态导入避免 coolapkEmoji → emojiImage → api/coolapk 的模块循环依赖。
  const { CoolapkTauriAPI } = await import('../api/coolapk');
  return CoolapkTauriAPI.getImageDataUrl(resourceUrl, readCacheOptions());
}

function loadEmojiImage(url: string): void {
  pending.add(url);
  void loadImageResource(url, fetchEmojiDataUrl)
    .then(() => { emojiImageVersion.value += 1; })
    .catch(() => { failed.add(url); })
    .finally(() => { pending.delete(url); });
}

/** 返回表情图片当前可用的地址：已缓存时返回 data URL，否则先返回原地址并在后台经原生代理加载。 */
export function resolveEmojiImageUrl(url: string): string {
  if (!isRemoteEmojiUrl(url)) return url;
  // 读取版本号，让调用方（模板 / computed）在图片数据就绪后重新渲染。
  void emojiImageVersion.value;
  const cached = getMemoryCachedResourceSync(url);
  if (cached) return cached;
  if (!pending.has(url) && !failed.has(url)) loadEmojiImage(url);
  return url;
}
